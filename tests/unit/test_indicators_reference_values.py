"""Эталонные ряды индикаторов и форма отказов (`TZ` §5.2, §13.1, задача `T-401`, `ADR-056`).

Три слоя доказательств, разные по природе:

* **этот файл** — ручной разбор малых рядов (значения выписаны по определению, без обращения к
  слою) и независимая эталонная реализация на точных рациональных числах (`Fraction`, корень —
  целочисленным извлечением `math.isqrt`) для ряда из 25 свечей;
* `tests/unit/property/test_indicator_invariants.py` — замкнутые свойства на рядах, построенных
  детерминированным генератором (`ADR-056` п. 6: `hypothesis` в зависимостях нет, и добавлять её
  этот срез не вправе);
* `tests/contract/test_indicators_contract.py` — соответствие текста `TZ` §5.2 реестру пакета.

Сравнение с рациональным эталоном идёт **не** «байт в байт», а с допуском `1·10⁻¹⁶`: слой считает
в общем `decimal.Context` (28 значащих разрядов), эталон — на точных дробях. Допуск на десять
порядков меньше порога кросс-чека `TZ` §5.2 (`1e-6` относительного), поэтому подмена окна или
схемы разогрева его красит: ошибка окна на одном баре меняет значение на десятки единиц. Значения
малых рядов выписаны точно и сверяются равенством (арифметика на этих числах точна) либо допуском
`1·10⁻²⁵`, когда результат — иррациональное число.

Сверка со значением серверного `GetTechAnalysis` здесь не выполняется и не подменяется: её нечем
выполнить до появления клиента и образа ответов брокера (`ADR-056` п. 11), а выдуманное «значение
от брокера» сделало бы проверку зелёной при неверных числах.
"""

from __future__ import annotations

import decimal
import math
from collections.abc import Sequence
from datetime import datetime
from decimal import Decimal
from fractions import Fraction
from typing import cast

import pytest

from packages.indicators import (
    IndicatorInputError,
    atr,
    bollinger_bands,
    closed_closes,
    closed_prefix,
    closes_of,
    defined_values,
    ema,
    first_defined_index,
    macd,
    rsi,
    rsi_value,
    sma,
    true_range,
)
from packages.indicators.series import Candle
from tests.unit.indicator_rows import (
    CUTOFF,
    INTERVAL_LENGTH,
    candle,
    reference_candles,
)

#: Допуск сравнения с рациональным эталоном (величины не нормализуются к шагу цены).
_ДОПУСК = Decimal("1E-16")
#: Допуск для значений, выписанных в тесте вручную: разность способов округления на 28-м знаке.
_ДОПУСК_РУЧНОГО = Decimal("1E-25")


# --- эталонная арифметика ------------------------------------------------------------


def _дробь(value: Decimal | int | str) -> Fraction:
    """Точная рациональная из десятичного значения (через строку — чтобы не потерять разряды)."""
    return Fraction(str(value))


def _десятичное(value: Fraction, precision: int = 40) -> Decimal:
    """Точная дробь в десятичное с запасом разрядов против точности слоя."""
    return decimal.Context(prec=precision).divide(value.numerator, value.denominator)


def _корень(value: Fraction, digits: int = 36) -> Fraction:
    """Корень точной дроби целочисленным извлечением — способ, независимый от слоя."""
    assert value >= 0, "корень из отрицательной дроби"
    scaled = value * 10 ** (2 * digits)
    root = math.isqrt(scaled.numerator * scaled.denominator)
    return Fraction(root, scaled.denominator * 10**digits)


def _точное(value: Fraction | Decimal, precision: int = 28) -> Decimal:
    """Значение в контексте точности слоя — для чисел, выписанных в тесте вручную."""
    if isinstance(value, Fraction):
        return decimal.Context(prec=precision).divide(value.numerator, value.denominator)
    return decimal.Context(prec=precision).create_decimal(str(value))


# --- фикстуры эталонного ряда --------------------------------------------------------


def _закрытия(candles: Sequence[Candle]) -> tuple[Decimal, ...]:
    return closes_of(candles)


def _закрытия_закрытых(
    candles: Sequence[Candle], now_utc: datetime = CUTOFF
) -> tuple[Decimal, ...]:
    """Цены закрытия закрытых свечей — единственная склейка, которую разрешает пакет."""
    return closed_closes(candles, interval_length=INTERVAL_LENGTH, now_utc=now_utc)


# --- сравнение с эталоном -------------------------------------------------------------


def _сверь_рациональный(
    reference: Sequence[Fraction | None],
    layer: Sequence[Decimal | None],
    *,
    why: str,
    tolerance: Decimal = _ДОПУСК,
) -> None:
    """Выровненный ряд против рационального эталона: длины, `None` в разогреве, допуск."""
    assert len(reference) == len(layer), f"{why}: длины рядов {len(reference)} и {len(layer)}"
    for index, (expected, actual) in enumerate(zip(reference, layer, strict=True)):
        if expected is None:
            assert actual is None, f"{why}:[{index}] слой дал {actual}, эталон — разогрев"
            continue
        assert actual is not None, f"{why}:[{index}] слой дал None вместо значения"
        wanted = _десятичное(expected)
        assert (
            abs(actual - wanted) <= tolerance
        ), f"{why}:[{index}] слой {actual}, эталон {wanted}, разность {abs(actual - wanted)}"


def _сверь_десятичные(
    reference: Sequence[Decimal | None],
    layer: Sequence[Decimal | None],
    *,
    why: str,
    tolerance: Decimal = _ДОПУСК,
) -> None:
    assert len(reference) == len(layer), f"{why}: длины рядов {len(reference)} и {len(layer)}"
    for index, (expected, actual) in enumerate(zip(reference, layer, strict=True)):
        if expected is None:
            assert actual is None, f"{why}:[{index}] слой дал {actual}, эталон — разогрев"
            continue
        assert actual is not None, f"{why}:[{index}] слой дал None вместо значения"
        assert (
            abs(actual - expected) <= tolerance
        ), f"{why}:[{index}] слой {actual}, эталон {expected}"


def _значения(row: Sequence[Decimal | None]) -> list[Decimal]:
    """Значения ряда без разогрева — своя реализация, чтобы не брать её из пакета."""
    out: list[Decimal] = []
    for value in row:
        if value is not None:
            out.append(value)
    return out


def _сма_наивно(closes: Sequence[Decimal], period: int) -> tuple[Decimal | None, ...]:
    """Вторая реализация SMA «в лоб»: сумма окна на каждом баре, без скользящей суммы."""
    out: list[Decimal | None] = []
    for index in range(len(closes)):
        if index + 1 < period:
            out.append(None)
        else:
            window = closes[index - period + 1 : index + 1]
            total = sum(window, Decimal(0))
            out.append(decimal.Context(prec=28).divide(total, Decimal(period)))
    return tuple(out)


# --- ручной разбор малых рядов --------------------------------------------------------


def test_SMA_малого_ряда_разобрана_вручную_окно_не_сдвигается_на_свечу() -> None:
    closes = [Decimal(value) for value in ("10.00", "11.00", "12.00", "13.00", "14.00")]
    row = sma(closes, 3)
    assert len(row) == len(closes)
    assert row[:2] == (None, None), "окно разогрева обязано быть названо рядом None"
    # 10+11+12 = 33 → 11; 11+12+13 = 36 → 12; 12+13+14 = 39 → 13.
    assert row[2] == Decimal("11")
    assert row[3] == Decimal("12")
    assert row[4] == Decimal("13")
    # Другое окно на той же позиции даёт другое число: подмена набора баров заметна сразу.
    assert sma(closes, 4)[3] == Decimal("11.5")
    assert sma(closes, 2)[1] == Decimal("10.5")
    assert sma(closes, 5)[4] == Decimal("12")
    # Скользящая сумма и пересчёт окна обязаны совпадать: иначе ошибка в вычитании вышедшего
    # бара была бы видна только на длинном ряду.
    assert sma(closes, 3) == _сма_наивно(closes, 3)


def test_SMA_по_свечам_и_по_ценам_закрытия_даёт_одинаковые_значения() -> None:
    """`§4.1`: SMA — среднее `close` за `period` свечей; мост к ценам — `closes_of`."""
    candles = reference_candles(12)
    assert sma(_закрытия(candles), 5) == sma([candle.close for candle in candles], 5)


def test_свечи_нельзя_подать_в_индикатор_вместо_цен_закрытия() -> None:
    """Тип входа проверяется явно: ряд свечей в `sma` — отказ, а не «среднее по high».

    Подмена типа намеренная, поэтому она оформлена `cast`: mypy не должен считать этот вызов
    корректным, а проверка типа в слое обязана ответить отказом, а не `AttributeError`.
    """
    candles = reference_candles(6)
    with pytest.raises(IndicatorInputError) as refusal:
        sma(cast("Sequence[Decimal]", candles), 3)
    text = str(refusal.value)
    assert "ожидается Decimal" in text, text
    assert "цена закрытия в позиции 0" in text, text
    assert "Candle" in text, text


def test_EMA_малого_ряда_разобрана_вручную_старт_это_SMA_окна() -> None:
    """`§4.1`: `K = 2/(N+1)`; старт — `SMA(N)` на баре `N − 1` (`ADR-056` п. 2)."""
    closes = [Decimal(value) for value in ("2.00", "4.00", "6.00", "8.00", "10.00")]
    row = ema(closes, 3)
    assert row[:2] == (None, None)
    assert row[2] == Decimal("4"), "старт — среднее первых трёх: (2+4+6)/3"
    # K = 2/4 = 1/2: следующее = 8·0.5 + 4·0.5 = 6.
    assert row[3] == Decimal("6")
    assert row[4] == Decimal("8")
    # `period = 1`: K = 1 → ряд совпадает с закрытиями, окна разогрева нет.
    assert ema(closes, 1) == tuple(closes)
    # Старт «от первого значения» (Cutler) дал бы на баре разогрева 100, а не среднее.
    row2 = ema([Decimal("100")] * 2 + [Decimal("0")] * 3, 3)
    разогрев = row2[2]
    assert разогрев is not None
    assert abs(разогрев - _десятичное(Fraction(200, 3))) <= _ДОПУСК_РУЧНОГО
    assert разогрев != Decimal(100), "Cutler-старт дал бы 100"


def test_RSI_ряда_только_вверх_это_100_а_плоский_ряд_тоже_100() -> None:
    """Замкнутое свойство `§4.1` и конвенция `avgLoss = 0 → RSI = 100` (`ADR-056` п. 3)."""
    rising = [Decimal(value) for value in ("10.00", "11.00", "12.00", "13.00", "14.00")]
    row = rsi(rising, 3)
    assert row[:3] == (None, None, None), "период приростов требует period+1 закрытий"
    assert row[3] == Decimal(100)
    assert row[4] == Decimal(100)
    falling = [Decimal(value) for value in ("10.00", "9.00", "8.00", "7.00", "6.00")]
    assert _значения(rsi(falling, 3)) == [Decimal(0), Decimal(0)]
    flat = rsi([Decimal("10.00")] * 6, 3)
    assert all(value == Decimal(100) for value in _значения(flat))


def test_RSI_шаблона_из_четырёх_закрытий_разобран_вручную() -> None:
    """Закрытия 10, 11, 10, 11: приросты 1, 0, 1 → 2/3; потери 0, 1, 0 → 1/3; RS = 2 → 66.(6)."""
    closes = [Decimal("10.00"), Decimal("11.00"), Decimal("10.00"), Decimal("11.00")]
    row = rsi(closes, 3)
    assert row[:3] == (None, None, None)
    значение = row[3]
    assert значение is not None
    expected = _десятичное(Fraction(200, 3))
    assert abs(значение - expected) <= _ДОПУСК_РУЧНОГО, f"{значение} против {expected}"


def test_границы_функции_значения_RSI_названы_числами() -> None:
    """`rsi_value` — одна точка границы домена; её значения выписаны по формуле `§4.1`."""
    assert rsi_value(Decimal(5), Decimal(0)) == Decimal(100)
    assert rsi_value(Decimal(0), Decimal(0)) == Decimal(100), "нет ни роста, ни падения"
    assert rsi_value(Decimal(0), Decimal(5)) == Decimal(0)
    assert rsi_value(Decimal(3), Decimal(1)) == Decimal(75)
    assert abs(rsi_value(Decimal(2), Decimal(3)) - Decimal(40)) <= _ДОПУСК_РУЧНОГО
    # Отрицательная «потеря» — не домен функции (`rsi` передаёт только неотрицательные сглаженные
    # значения), но арифметика здесь честная и без ограничения сверху: границ домена в самой
    # функции нет, их держит замкнутая проба на `rsi` — это названо, а не исправлено молча.
    assert rsi_value(Decimal(-3), Decimal(1)) == Decimal(150)


def test_истинный_диапазон_разобран_вручную_по_трем_слагаемым() -> None:
    """`§4.1`: `max(high − low, |prev_close − high|, |prev_close − low|)`."""
    first = candle(
        0, open_value=Decimal("10"), high=Decimal("12"), low=Decimal("9"), close=Decimal("11")
    )
    second = candle(
        1, open_value=Decimal("19"), high=Decimal("21"), low=Decimal("19"), close=Decimal("20")
    )
    third = candle(
        2, open_value=Decimal("6"), high=Decimal("6"), low=Decimal("4"), close=Decimal("5")
    )
    assert true_range(first, None) == Decimal("3"), "первой свече не с чем сравнивать"
    # Вторая: high−low = 2, |11−21| = 10, |11−19| = 8 → 10.
    assert true_range(second, first.close) == Decimal("10")
    # Третья: high−low = 2, |20−6| = 14, |20−4| = 16 → 16 (гэп целиком входит в TR).
    assert true_range(third, second.close) == Decimal("16")
    # Слой использует знаковые разности (`high − prev`, `prev − low`), эталон — модули: они
    # дают тот же максимум, потому что сумма этих двух разностей равна `high − low` ≥ 0.
    assert true_range(third, second.close) == max(
        third.high - third.low,
        abs(second.close - third.high),
        abs(second.close - third.low),
    )
    # Идеальная свеча (`high = low = close`) даёт нулевой диапазон.
    perfect = candle(
        0, open_value=Decimal("7"), high=Decimal("7"), low=Decimal("7"), close=Decimal("7")
    )
    assert true_range(perfect, None) == Decimal(0)
    assert true_range(perfect, Decimal("7")) == Decimal(0)


def test_ATR_малого_ряда_разобран_вручную_старт_среднее_первых_TR() -> None:
    """Старт — среднее первых `period` значений TR (индекс `period − 1`), дальше закон Уайлдера."""
    candles = [
        candle(
            0, open_value=Decimal("10"), high=Decimal("12"), low=Decimal("9"), close=Decimal("11")
        ),
        candle(
            1, open_value=Decimal("19"), high=Decimal("21"), low=Decimal("19"), close=Decimal("20")
        ),
        candle(2, open_value=Decimal("6"), high=Decimal("6"), low=Decimal("4"), close=Decimal("5")),
    ]
    assert true_range(candles[0], None) == Decimal("3")
    assert true_range(candles[1], candles[0].close) == Decimal("10")
    assert true_range(candles[2], candles[1].close) == Decimal("16")
    row = atr(candles, 3)
    assert row[:2] == (None, None)
    assert row[2] == _точное(Fraction(3 + 10 + 16, 3)), "старт — простое среднее трёх TR"
    # `period = 1`: TR первой свечи, дальше `(prev·0 + TR)/1` = сами TR.
    assert atr(candles, 1) == (Decimal("3"), Decimal("10"), Decimal("16"))
    # Сдвиг старта на бар (вариант «первое значение на индексе `period`») дал бы None здесь.
    assert atr(candles, 2)[1] == _точное(Fraction(13, 2))


def test_полосы_малого_ряда_разобраны_вручную_с_популяционной_дисперсией() -> None:
    """`§4.1`: `σ = sqrt(mean((close − SMA)²))` — деление на `period`, не на `period − 1`."""
    closes = [Decimal(v) for v in ("2.00", "4.00", "4.00", "4.00", "5.00", "5.00", "7.00", "9.00")]
    bands = bollinger_bands(closes, 4, Decimal("2"))
    assert bands.middle[:3] == (None, None, None)
    middle3, upper3, lower3 = bands.middle[3], bands.upper[3], bands.lower[3]
    assert middle3 is not None
    assert upper3 is not None
    assert lower3 is not None
    # Окно 2,4,4,4: средняя 3.5; квадраты отклонений 2.25, .25, .25, .25 → сумма 3 → σ = √0.75.
    assert middle3 == Decimal("3.5")
    sigma = _десятичное(_корень(Fraction(3, 4)))
    assert abs((upper3 - middle3) / 2 - sigma) <= _ДОПУСК_РУЧНОГО
    # Знаменатель `period − 1` дал бы σ = 1 и верхнюю полосу 5.5 — это уже другой индикатор.
    assert abs(upper3 - Decimal("5.5")) > Decimal("0.1")
    assert abs(lower3 - (upper3 - 2 * (upper3 - middle3))) <= _ДОПУСК_РУЧНОГО
    # Следующее окно 4,4,4,5: средняя 4.25, сумма квадратов 0.75 → σ = √(3/16).
    middle4, upper4 = bands.middle[4], bands.upper[4]
    assert middle4 is not None
    assert upper4 is not None
    assert middle4 == Decimal("4.25")
    assert abs((upper4 - middle4) / 2 - _десятичное(_корень(Fraction(3, 16)))) <= _ДОПУСК
    # `bb_dev = 0` разрешён: полосы слились со средней, а не отказывают (`ADR-056` п. 5).
    flat = bollinger_bands([Decimal("5")] * 6, 3, Decimal(0))
    assert flat.upper[2] == flat.middle[2] == flat.lower[2]


def test_MACD_разобран_вручную_сигнал_сглаживает_определённую_часть_линии() -> None:
    """`§4.1`: `MACD = EMA_fast − EMA_slow`; сигнальная — `EMA(signal)`; гистограмма — разность."""
    closes = [Decimal(v) for v in ("1.00", "2.00", "3.00", "4.00", "5.00", "6.00", "7.00")]
    result = macd(closes, fast=2, slow=4, signal_period=2)
    assert len(result.line) == len(result.signal) == len(result.histogram) == len(closes)
    # EMA(fast=2): [None, 1.5, 2.5, 3.5, 4.5, 5.5, 6.5];
    # EMA(slow=4): [None, None, None, 2.5, 3.5, 4.5, 5.5] — старт обеих равен SMA окна.
    assert result.line[:3] == (None, None, None), "линия определена с индекса slow − 1"
    assert result.line[3] == Decimal("1")
    assert result.line[6] == Decimal("1")
    # Сигнальная линия сглаживает только определённую часть разности (индекс 3 и правее).
    assert result.signal[:4] == (None, None, None, None)
    assert result.signal[4] == Decimal("1")
    assert result.histogram[4] == Decimal(0)
    assert result.histogram[6] == Decimal(0)
    # На ровном ряду линия и гистограмма тождественно нулевые.
    flat = macd([Decimal("9")] * 8, fast=3, slow=5, signal_period=3)
    assert all(value == Decimal(0) for value in _значения(flat.line))
    assert all(value == Decimal(0) for value in _значения(flat.histogram))
    # Гистограмма — разность тех же рядов, а не третий расчёт.
    for index in range(len(result.line)):
        line_value, signal_value, histogram_value = (
            result.line[index],
            result.signal[index],
            result.histogram[index],
        )
        if line_value is None:
            assert signal_value is None
            assert histogram_value is None
            continue
        if signal_value is None:
            # Разогрев сигнальной линии: гистограмма тоже пуста, а не «ноль разности».
            assert histogram_value is None
            continue
        assert histogram_value is not None
        assert histogram_value == line_value - signal_value


def test_значения_не_нормализуются_к_шагу_цены_инструмента() -> None:
    """`ADR-056` п. 4: индикатор — не заявка; нормализация цены относится к `order_executor`."""
    средняя_1_2 = sma([Decimal("1"), Decimal("2")], 2)[1]
    assert средняя_1_2 is not None
    assert средняя_1_2 == Decimal("1.5")
    assert средняя_1_2.as_tuple().exponent == -1
    средняя_0_1 = ema([Decimal("0"), Decimal("1")], 2)[1]
    assert средняя_0_1 is not None
    assert средняя_0_1 == Decimal("0.5")
    # Деление на три сохраняет полные 28 значащих разрядов: шаг цены здесь не применялся.
    значение = sma([Decimal("1"), Decimal("2"), Decimal("1")], 3)[2]
    assert значение is not None
    assert abs(значение - _десятичное(Fraction(4, 3))) <= Decimal("1E-27")
    assert abs(значение - Decimal("1.33")) > Decimal("0.001"), "значение срезано до шага цены"


# --- эталонные реализации: второй раз, сознательно ------------------------------------


def _сма_эталон(closes: Sequence[Decimal], period: int) -> list[Fraction | None]:
    values = [_дробь(value) for value in closes]
    out: list[Fraction | None] = []
    for index in range(len(values)):
        if index + 1 < period:
            out.append(None)
        else:
            out.append(sum(values[index - period + 1 : index + 1], Fraction(0)) / period)
    return out


def _ema_по_дробям(values: Sequence[Fraction], period: int) -> list[Fraction | None]:
    out: list[Fraction | None] = [None] * len(values)
    if len(values) < period:
        return out
    previous = sum(values[:period], Fraction(0)) / period
    out[period - 1] = previous
    coefficient = Fraction(2, period + 1)
    for index in range(period, len(values)):
        previous = coefficient * (values[index] - previous) + previous
        out[index] = previous
    return out


def _ema_эталон(closes: Sequence[Decimal], period: int) -> list[Fraction | None]:
    return _ema_по_дробям([_дробь(value) for value in closes], period)


def _итог_rsi(average_gain: Fraction, average_loss: Fraction) -> Decimal:
    if average_loss == 0:
        return Decimal(100)
    gain = _десятичное(average_gain)
    loss = _десятичное(average_loss)
    return Decimal(100) - decimal.Context(prec=40).divide(Decimal(100), Decimal(1) + gain / loss)


def _rsi_эталон(closes: Sequence[Decimal], period: int) -> list[Decimal | None]:
    """Приросты и потери — точные дроби; итоговая формула — в десятичных с 40 разрядами.

    Второй член сглажения берётся из прироста **предыдущего** бара (`(avg·(N−1) + current)/N`,
    закон Уайлдера, названный в `§5.2`), а не из прироста текущего бара.
    """
    values = [_дробь(value) for value in closes]
    out: list[Decimal | None] = [None] * len(values)
    if len(values) < period + 1:
        return out
    gains = [max(values[i] - values[i - 1], Fraction(0)) for i in range(1, len(values))]
    losses = [max(values[i - 1] - values[i], Fraction(0)) for i in range(1, len(values))]
    average_gain = sum(gains[:period], Fraction(0)) / period
    average_loss = sum(losses[:period], Fraction(0)) / period
    out[period] = _итог_rsi(average_gain, average_loss)
    for index in range(period + 1, len(values)):
        average_gain = (average_gain * (period - 1) + gains[index - 1]) / period
        average_loss = (average_loss * (period - 1) + losses[index - 1]) / period
        out[index] = _итог_rsi(average_gain, average_loss)
    return out


def _tr_эталон(candles: Sequence[Candle]) -> list[Fraction]:
    out: list[Fraction] = []
    for index, candle_row in enumerate(candles):
        high, low = _дробь(candle_row.high), _дробь(candle_row.low)
        if index == 0:
            out.append(high - low)
        else:
            previous = _дробь(candles[index - 1].close)
            out.append(max(high - low, abs(previous - high), abs(previous - low)))
    return out


def _atr_эталон(candles: Sequence[Candle], period: int) -> list[Fraction | None]:
    ranges = _tr_эталон(candles)
    out: list[Fraction | None] = [None] * len(ranges)
    if len(ranges) < period:
        return out
    previous = sum(ranges[:period], Fraction(0)) / period
    out[period - 1] = previous
    for index in range(period, len(ranges)):
        previous = (previous * (period - 1) + ranges[index]) / period
        out[index] = previous
    return out


def _полосы_эталон(
    closes: Sequence[Decimal], period: int, multiplier: Decimal
) -> tuple[list[Fraction | None], list[Fraction | None], list[Fraction | None]]:
    """Дисперсия делится на `period` (популяционная, `§4.1`); корень — целочисленный, эталонный."""
    values = [_дробь(value) for value in closes]
    middle: list[Fraction | None] = [None] * len(values)
    upper: list[Fraction | None] = [None] * len(values)
    lower: list[Fraction | None] = [None] * len(values)
    scale = _дробь(multiplier)
    for index in range(len(values)):
        if index + 1 < period:
            continue
        window = values[index - period + 1 : index + 1]
        center = sum(window, Fraction(0)) / period
        variance = sum([(value - center) ** 2 for value in window], Fraction(0)) / period
        width = scale * _корень(variance)
        middle[index], upper[index], lower[index] = center, center + width, center - width
    return middle, upper, lower


def _макд_эталон(
    closes: Sequence[Decimal], fast: int, slow: int, signal_period: int
) -> tuple[list[Fraction | None], list[Fraction | None], list[Fraction | None]]:
    fast_line = _ema_эталон(closes, fast)
    slow_line = _ema_эталон(closes, slow)
    line: list[Fraction | None] = [
        None if left is None or right is None else left - right
        for left, right in zip(fast_line, slow_line, strict=True)
    ]
    signal: list[Fraction | None] = [None] * len(line)
    histogram: list[Fraction | None] = [None] * len(line)
    start = next((index for index, value in enumerate(line) if value is not None), None)
    if start is None:
        return line, signal, histogram
    defined = [value for value in line[start:] if value is not None]
    smoothed = _ema_по_дробям(defined, signal_period)
    for offset, value in enumerate(smoothed):
        if value is None:
            continue
        index = start + offset
        разность = line[index]
        assert разность is not None
        signal[index] = value
        histogram[index] = разность - value
    return line, signal, histogram


# --- длинный эталонный ряд ------------------------------------------------------------


def test_SMA_длинного_ряда_совпадает_с_рациональным_эталоном() -> None:
    closes = _закрытия_закрытых(reference_candles(25))
    for period in (1, 3, 7, 9, 14, 20, 25):
        _сверь_рациональный(_сма_эталон(closes, period), sma(closes, period), why=f"SMA {period}")
        _сверь_рациональный(
            _сма_эталон(closes, period),
            _сма_наивно(closes, period),
            why=f"SMA наивно {period}",
        )


def test_EMA_длинного_ряда_совпадает_с_рациональным_эталоном() -> None:
    closes = _закрытия_закрытых(reference_candles(25))
    for period in (1, 2, 3, 9, 12, 26):
        _сверь_рациональный(_ema_эталон(closes, period), ema(closes, period), why=f"EMA {period}")


def test_RSI_длинного_ряда_совпадает_с_рациональным_эталоном_Уайлдера() -> None:
    closes = _закрытия_закрытых(reference_candles(25))
    for period in (1, 2, 3, 6, 9, 14):
        _сверь_десятичные(_rsi_эталон(closes, period), rsi(closes, period), why=f"RSI {period}")


def test_ATR_длинного_ряда_совпадает_с_рациональным_эталоном() -> None:
    closed = closed_prefix(reference_candles(25), interval_length=INTERVAL_LENGTH, now_utc=CUTOFF)
    for period in (1, 2, 3, 7, 14):
        _сверь_рациональный(_atr_эталон(closed, period), atr(closed, period), why=f"ATR {period}")


def test_полосы_длинного_ряда_совпадают_с_рациональным_эталоном() -> None:
    closes = _закрытия_закрытых(reference_candles(25))
    for period in (2, 5, 14, 20):
        for multiplier in (Decimal(0), Decimal("1"), Decimal("2"), Decimal("2.5")):
            middle, upper, lower = _полосы_эталон(closes, period, multiplier)
            bands = bollinger_bands(closes, period, multiplier)
            _сверь_рациональный(middle, bands.middle, why=f"BB middle {period}/{multiplier}")
            _сверь_рациональный(upper, bands.upper, why=f"BB upper {period}/{multiplier}")
            _сверь_рациональный(lower, bands.lower, why=f"BB lower {period}/{multiplier}")
            assert bands.middle == sma(closes, period), "средняя полос — тот же SMA, что и `sma`"
            for index in range(len(closes)):
                low_line, mid_line, top_line = (
                    bands.lower[index],
                    bands.middle[index],
                    bands.upper[index],
                )
                if top_line is None:
                    assert low_line is None
                    assert mid_line is None
                    continue
                assert low_line is not None
                assert mid_line is not None
                assert low_line <= mid_line <= top_line


def test_MACD_длинного_ряда_совпадает_с_рациональным_эталоном() -> None:
    closes = _закрытия_закрытых(reference_candles(25))
    for fast, slow, signal_period in ((1, 2, 1), (5, 12, 6), (9, 21, 7), (12, 26, 9)):
        line, signal, histogram = _макд_эталон(closes, fast, slow, signal_period)
        result = macd(closes, fast=fast, slow=slow, signal_period=signal_period)
        _сверь_рациональный(line, result.line, why=f"MACD line {fast}/{slow}")
        _сверь_рациональный(signal, result.signal, why=f"MACD signal {signal_period}")
        _сверь_рациональный(histogram, result.histogram, why=f"MACD hist {signal_period}")


# --- форма ответа: разогрев, короткий ряд, независимость от длины истории -------------


def test_окно_разогрева_каждого_семейства_названо_числом_свечей() -> None:
    """Форма ответа «значения ещё нет» — часть контракта слоя; числа закреплены этим замером."""
    candles = closed_prefix(reference_candles(30), interval_length=INTERVAL_LENGTH, now_utc=CUTOFF)
    closes = closes_of(candles)
    period = 7
    rows = {
        "SMA": sma(closes, period),
        "EMA": ema(closes, period),
        "RSI": rsi(closes, period),
        "ATR": atr(candles, period),
        "BB": bollinger_bands(closes, period, Decimal("2")).middle,
    }
    expected_start = {"SMA": 6, "EMA": 6, "RSI": 7, "ATR": 6, "BB": 6}
    for family, row in rows.items():
        assert len(row) == len(closes), f"{family}: ряд не выровнен по входу"
        start = expected_start[family]
        assert all(value is None for value in row[:start]), f"{family}: окно разогрева короче"
        assert row[start] is not None, f"{family}: первое значение ждалось на индексе {start}"
        assert first_defined_index(row) == start
    fast, slow, signal_period = 5, 12, 6
    result = macd(closes, fast=fast, slow=slow, signal_period=signal_period)
    assert first_defined_index(result.line) == slow - 1
    assert first_defined_index(result.signal) == slow + signal_period - 2
    assert first_defined_index(result.histogram) == slow + signal_period - 2


def test_ряд_короче_окна_это_ряд_None_а_не_пустой_ответ_и_не_отказ() -> None:
    """Форма ответа короткого ряда: длины соблюдены, значений нет («данных мало»)."""
    closes = tuple(Decimal(v) for v in ("1.00", "2.00", "3.00"))
    result = macd(closes, fast=1, slow=5, signal_period=3)
    rows = [
        sma(closes, 4),
        ema(closes, 9),
        rsi(closes, 9),
        bollinger_bands(closes, 4, Decimal("2")).middle,
        result.line,
        result.signal,
        result.histogram,
    ]
    for row in rows:
        assert len(row) == len(closes)
        assert all(value is None for value in row), "значение из ниоткуда"
    assert all(value is None for value in atr(reference_candles(3), 9))
    assert first_defined_index(rows[0]) is None, "«данных нет вовсе» обязано различаться"


def test_значение_на_баре_не_зависит_от_длины_истории_справа() -> None:
    """`ADR-056` п. 4: один контекст точности — ряд 12 и ряд 30 баров дают одно число на общем
    баре; второй путь расчёта (другой порядок операций) дал бы расхождение на последних знаках."""
    короткие = _закрытия_закрытых(reference_candles(12))
    длинные = _закрытия_закрытых(reference_candles(30))
    assert длинные[: len(короткие)] == короткие
    last = len(короткие) - 1
    for period in (3, 7, 9):
        assert sma(длинные, period)[last] == sma(короткие, period)[last]
        assert ema(длинные, period)[last] == ema(короткие, period)[last]
        assert rsi(длинные, period)[last] == rsi(короткие, period)[last]
        assert (
            bollinger_bands(длинные, period, Decimal("2")).upper[last]
            == bollinger_bands(короткие, period, Decimal(2)).upper[last]
        )
    assert (
        atr(
            closed_prefix(reference_candles(30), interval_length=INTERVAL_LENGTH, now_utc=CUTOFF), 7
        )[last]
        == atr(
            closed_prefix(reference_candles(12), interval_length=INTERVAL_LENGTH, now_utc=CUTOFF), 7
        )[last]
    )


def test_defined_values_и_first_defined_index_различают_мало_и_ничего() -> None:
    """Служебная пара нужна вызывающему слою: `None` в хвосте — не «значение ноль»."""
    короткий = sma(tuple(Decimal(v) for v in ("1.00", "2.00", "3.00")), 5)
    assert defined_values(короткий) == ()
    assert first_defined_index(короткий) is None
    ряд = sma(tuple(Decimal(v) for v in ("1.00", "2.00", "3.00")), 2)
    assert defined_values(ряд) == (Decimal("1.5"), Decimal("2.5"))
    assert first_defined_index(ряд) == 1
