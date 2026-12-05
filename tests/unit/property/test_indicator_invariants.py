"""Замкнутые свойства индикаторного слоя (`TZ` §5.3, `AC-market-data-03` (3),
`REQ-strategy-ta-01`, `REQ-strategy-ta-02`, задача `T-401`, `ADR-056` п. 6).

Числовые эталоны — в `tests/unit/test_indicators_reference_values`, закрытая свеча и отказы —
в `tests/unit/test_indicators_closed_candles`. Здесь проверяются свойства, которые нельзя
выразить одним числом: границы значений (`§5.3`: `RSI` в процентах, `ATR` в деньгах), выравнивание
ряда, длина прогрева, инвариантность к сдвигу и масштабу цен, вырожденные ряды и отсутствие
заглядывания вперёд (`REQ-strategy-ta-01`, `AC-market-data-03`).

Замысел проверки: **генератора случайных входов нет**. Пакета проверки гипотез (`hypothesis`) в
зависимостях нет, а новая строка в списке зависимостей — решение заказчика, поэтому семейства
входов и параметры замкнуты здесь (`ROWS`, `PERIODS`, `MACD_TRIPLES`, `BB_DEVS`): свойство
проверяется на всей декартовой паре, а не на случайной выборке. Граница названа честно — покрытие
фиксировано перечнем, и расширить его можно только новой строкой в этом файле.

Сдвиг и масштаб сравниваются с допуском: арифметика слоя — 28 значащих знаков
(`ROUND_HALF_EVEN`), точная алгебра говорит о равенстве, а разность появляется только из
округления последнего разряда. Относительный допуск `1e-18` примерно на восемь порядков меньше
любого реального дефекта и на восемь порядков больше машинного шума.
"""

from __future__ import annotations

from datetime import timedelta
from decimal import Decimal
from typing import Final

import pytest

from packages.indicators import (
    INDICATOR_PRECISION,
    atr,
    bollinger_bands,
    closed_prefix,
    closes_of,
    ema,
    macd,
    rsi,
    sma,
)
from packages.indicators.averages import Bands
from packages.indicators.series import Candle
from tests.unit.indicator_rows import (
    CUTOFF,
    INTERVAL_LENGTH,
    candle,
    falling_candles,
    reference_candles,
    rising_candles,
    sawtooth_candles,
)

#: Норма точности из TZ §5.3 (ADR-056 п. 5): число закреплено здесь, а не читается из
#: пакета, иначе проверка «значащих знаков не больше нормы» стала бы самоутверждением.
_NORMA: Final = 28

#: Замкнутое семейство входов: тренд с гэпами, только вверх, только вниз, пила, ровный ряд.
ROWS: Final[dict[str, list[Candle]]] = {
    "тренд-с-гэпами": reference_candles(30),
    "только-вверх": rising_candles(30),
    "только-вниз": falling_candles(30),
    "пила": sawtooth_candles(30),
    "ровный-ряд": [],  # заполняется ниже: цена постоянна, OHLC совпадают
}

#: Замкнутый набор окон: все проверки идут по всей паре «ряд × окно».
PERIODS: Final[tuple[int, ...]] = (2, 3, 5, 7, 9, 14, 20)

#: Замкнутый набор троек (`ema_fast`, `ema_slow`, `macd_signal`).
MACD_TRIPLES: Final[tuple[tuple[int, int, int], ...]] = (
    (2, 5, 2),
    (3, 7, 3),
    (5, 12, 6),
    (7, 14, 6),
)

#: Замкнутый набор `bb_dev`: ноль (полосы схлопнуты в среднюю), единица, два, дробное.
BB_DEVS: Final[tuple[Decimal, ...]] = (Decimal("0"), Decimal("1"), Decimal("2"), Decimal("2.5"))

_ROW_NAMES: Final[tuple[str, ...]] = tuple(ROWS)


def _ровный_ряд(count: int = 30, price: Decimal = Decimal("12.50")) -> list[Candle]:
    """Все свечи с одинаковыми `open = high = low = close`: вырожденный вход для границ свойств."""
    return [
        candle(index, open_value=price, high=price, low=price, close=price, volume=100 + index)
        for index in range(count)
    ]


ROWS["ровный-ряд"] = _ровный_ряд()


def _допуск(value: Decimal) -> Decimal:
    """Относительный допуск сравнения: шум округления 28-значной арифметики."""
    return Decimal(1).scaleb(-18) * max(Decimal(1), abs(value))


def _близко(left: Decimal | None, right: Decimal | None) -> bool:
    if left is None or right is None:
        return left is None and right is None
    return abs(left - right) <= _допуск(max(left, right, key=abs))


def _первое_значение(row: tuple[Decimal | None, ...]) -> int | None:
    """Позиция первого определённого значения; `None` — значений нет вовсе."""
    for index, value in enumerate(row):
        if value is not None:
            return index
    return None


def _ширина(bands: Bands) -> tuple[Decimal | None, ...]:
    """Ширина полос (upper minus lower) построчно: собственного ряда отклонения пакет не отдаёт."""
    out: list[Decimal | None] = []
    for низ, верх in zip(bands.lower, bands.upper, strict=True):
        out.append(None if низ is None or верх is None else верх - низ)
    return tuple(out)


def _значения(row: tuple[Decimal | None, ...]) -> list[Decimal]:
    """Определённые значения ряда: пустой ответ — отдельный провал, а не «всё совпало»."""
    return [value for value in row if value is not None]


def _ряд(name: str) -> list[Candle]:
    return ROWS[name]


def _цены(name: str) -> tuple[Decimal, ...]:
    return closes_of(_ряд(name))


def _преобразовать(ряд: list[Candle], сдвиг: Decimal, множитель: Decimal) -> list[Candle]:
    """Тот же ряд свечей со сдвинутыми и масштабированными ценами (объёмы и время не меняются)."""

    def scaled(value: Decimal) -> Decimal:
        return (value + сдвиг) * множитель

    return [
        candle(
            index,
            open_value=scaled(candle_row.open),
            high=scaled(candle_row.high),
            low=scaled(candle_row.low),
            close=scaled(candle_row.close),
            volume=candle_row.volume,
            ts=candle_row.ts,
            interval=candle_row.interval,
        )
        for index, candle_row in enumerate(ряд)
    ]


# --- границы значений (`TZ` §5.3) -----------------------------------------------------


@pytest.mark.parametrize("row_name", _ROW_NAMES)
@pytest.mark.parametrize("period", PERIODS)
def test_RSI_в_процентах_и_в_границах_0_100(row_name: str, period: int) -> None:
    """`§5.3`: `RSI` — проценты; выход за `[0, 100]` означал бы ошибку сглаживания Уайлдера."""
    for value in rsi(_цены(row_name), period):
        if value is None:
            continue
        assert Decimal(0) <= value <= Decimal(100), f"{row_name}: {value} вне процентов"


@pytest.mark.parametrize("row_name", _ROW_NAMES)
@pytest.mark.parametrize("period", PERIODS)
def test_SMA_лежит_в_диапазоне_окна(row_name: str, period: int) -> None:
    prices = _цены(row_name)
    for index, value in enumerate(sma(prices, period)):
        if value is None:
            continue
        window = prices[index - period + 1 : index + 1]
        lo, hi = min(window), max(window)
        assert lo - _допуск(hi) <= value <= hi + _допуск(hi), f"{row_name}: окно {index}"


@pytest.mark.parametrize("row_name", _ROW_NAMES)
@pytest.mark.parametrize("period", PERIODS)
def test_ATR_в_деньгах_не_отрицателен_и_не_больше_размаха_ряда(row_name: str, period: int) -> None:
    """`§5.3`: `ATR` — в деньгах инструмента; максимум любой `TR` — размах всего ряда."""
    ряд = _ряд(row_name)
    размах = max(candle_row.high for candle_row in ряд) - min(candle_row.low for candle_row in ряд)
    for value in atr(ряд, period):
        if value is None:
            continue
        assert Decimal(0) <= value <= размах + _допуск(размах), f"{row_name}: {value}"


@pytest.mark.parametrize("row_name", _ROW_NAMES)
@pytest.mark.parametrize("period", PERIODS)
@pytest.mark.parametrize("bb_dev", BB_DEVS)
def test_полосы_упорядочены_и_симметричны(row_name: str, period: int, bb_dev: Decimal) -> None:
    """`lower ≤ mid ≤ upper`, ширина симметрична, `bb_dev = 0` схлопывает полосы в среднюю."""
    bands = bollinger_bands(_цены(row_name), period, bb_dev)
    for lower, mid, upper in zip(bands.lower, bands.middle, bands.upper, strict=True):
        if mid is None:
            assert lower is None
            assert upper is None
            continue
        assert lower is not None
        assert upper is not None
        assert lower <= mid + _допуск(mid)
        assert mid <= upper + _допуск(mid)
        assert abs((mid - lower) - (upper - mid)) <= _допуск(upper - lower)
        if bb_dev == 0:
            assert lower == mid == upper
    # средняя полоса — то же число, что `SMA` того же окна: одна функция на два места.
    assert bands.middle == sma(_цены(row_name), period)


@pytest.mark.parametrize("row_name", _ROW_NAMES)
@pytest.mark.parametrize("triple", MACD_TRIPLES)
def test_линия_MACD_и_сигнальная_лежат_в_диапазоне_линии(
    row_name: str, triple: tuple[int, int, int]
) -> None:
    """`macd` = разница двух `EMA`, `macd_signal` = `EMA` по определённой части линии (`§4.1`)."""
    fast, slow, signal_period = triple
    result = macd(_цены(row_name), fast=fast, slow=slow, signal_period=signal_period)
    известная = [value for value in result.line if value is not None]
    lo, hi = min(известная), max(известная)
    for line, signal, hist in zip(result.line, result.signal, result.histogram, strict=True):
        if line is not None:
            assert lo - _допуск(hi) <= line <= hi + _допуск(hi)
        if signal is None:
            assert hist is None
            continue
        assert line is not None
        assert hist is not None
        assert lo - _допуск(hi) <= signal <= hi + _допуск(hi)
        эталон = max(abs(line), abs(signal), Decimal(1))
        assert abs((line - signal) - hist) <= _допуск(эталон)


# --- выравнивание и длина прогрева ---------------------------------------------------


@pytest.mark.parametrize("row_name", _ROW_NAMES)
@pytest.mark.parametrize("period", PERIODS)
def test_ряд_выровнен_по_входу_длина_совпадает_с_числом_свечей(row_name: str, period: int) -> None:
    """`§5.3`: `None` в period-1 начальных барах, а не сдвиг массива и не ноль вместо значения."""
    ряд, prices = _ряд(row_name), _цены(row_name)
    bands = bollinger_bands(prices, period, Decimal("2"))
    rows = {
        "SMA": sma(prices, period),
        "EMA": ema(prices, period),
        "RSI": rsi(prices, period),
        "ATR": atr(ряд, period),
        "BB": bands.middle,
    }
    for family, row in rows.items():
        assert len(row) == len(prices), f"{family}: длина ряда не равна числу свечей"


@pytest.mark.parametrize("row_name", _ROW_NAMES)
@pytest.mark.parametrize("period", PERIODS)
def test_первое_значение_появляется_на_эталонном_баре_прогрева(row_name: str, period: int) -> None:
    """Длина прогрева названа: `SMA/EMA/ATR/BB` — `period-1`, `RSI` — `period` (`§4.1`)."""
    prices, ряд = _цены(row_name), _ряд(row_name)
    expectation = {
        "SMA": sma(prices, period),
        "EMA": ema(prices, period),
        "RSI": rsi(prices, period),
        "ATR": atr(ряд, period),
        "BB": bollinger_bands(prices, period, Decimal("2")).middle,
    }
    warmup = {
        "SMA": period - 1,
        "EMA": period - 1,
        "RSI": period,
        "ATR": period - 1,
        "BB": period - 1,
    }
    for family, row in expectation.items():
        first = _первое_значение(row)
        assert (
            first == warmup[family]
        ), f"{family}: первое значение в {first}, ждали {warmup[family]}"
        assert all(value is None for value in row[: first - 1])


@pytest.mark.parametrize("triple", MACD_TRIPLES)
def test_прогрев_MACD_равен_сумме_двух_окон(triple: tuple[int, int, int]) -> None:
    """Линия — с `ema_slow-1`, сигнальная — ещё через `macd_signal-1` (`REQ-strategy-ta-02`)."""
    fast, slow, signal_period = triple
    result = macd(_цены("тренд-с-гэпами"), fast=fast, slow=slow, signal_period=signal_period)
    assert _первое_значение(result.line) == slow - 1
    assert _первое_значение(result.signal) == slow + signal_period - 2
    assert _первое_значение(result.histogram) == slow + signal_period - 2
    assert len(result.line) == len(result.signal) == len(result.histogram) == 30


# --- инвариантность к сдвигу и масштабу ----------------------------------------------


@pytest.mark.parametrize("row_name", _ROW_NAMES)
@pytest.mark.parametrize("period", PERIODS)
def test_сдвиг_цен_на_константу_не_меняет_осциллятор(row_name: str, period: int) -> None:
    """Прибавить константу: `RSI` не меняется, средние и полосы сдвигаются на ту же величину."""
    сдвиг = Decimal("1000.25")
    prices, сдвинутые = (
        _цены(row_name),
        closes_of(_преобразовать(_ряд(row_name), сдвиг, Decimal(1))),
    )
    assert rsi(сдвинутые, period) == rsi(prices, period)
    for original, shifted in zip(sma(prices, period), sma(сдвинутые, period), strict=True):
        if original is None:
            assert shifted is None
            continue
        assert shifted is not None
        assert abs((original + сдвиг) - shifted) <= _допуск(abs(original) + abs(сдвиг))
    assert _близко_all(ema(prices, period), ema(сдвинутые, period), сдвиг)
    base, shifted_bands = (
        bollinger_bands(prices, period, Decimal("2")),
        bollinger_bands(сдвинутые, period, Decimal(2)),
    )
    assert _близко_all(base.middle, shifted_bands.middle, сдвиг)
    assert _близко_all(base.lower, shifted_bands.lower, сдвиг)
    assert _близко_all(base.upper, shifted_bands.upper, сдвиг)
    assert _близко_all(_ширина(base), _ширина(shifted_bands), Decimal(0))
    assert atr(_преобразовать(_ряд(row_name), сдвиг, Decimal(1)), period) == atr(
        _ряд(row_name), period
    )


@pytest.mark.parametrize("row_name", _ROW_NAMES)
@pytest.mark.parametrize("period", PERIODS)
def test_умножение_цен_на_коэффициент_масштабирует_значения(row_name: str, period: int) -> None:
    """Умножить цены на положительное число: значения масштабируются, `RSI` и форма полос — нет."""
    множитель = Decimal("7")
    prices, scaled = (
        _цены(row_name),
        closes_of(_преобразовать(_ряд(row_name), Decimal(0), множитель)),
    )
    # RSI от масштаба не зависит, но точного равенства здесь не ждём: сглаживание Уайлдера
    # делит на период, а деление округляется к 28 значащим знакам — при разных ценах
    # последний разряд результата расходится. Сравнение с относительным допуском.
    assert _близко_all(rsi(prices, period), rsi(scaled, period), Decimal(0)), row_name
    for original, shifted in zip(sma(prices, period), sma(scaled, period), strict=True):
        if original is None:
            assert shifted is None
            continue
        assert shifted is not None
        assert abs(original * множитель - shifted) <= _допуск(abs(original * множитель))
    исходные_полосы = _ширина(bollinger_bands(prices, period, Decimal("2")))
    scaled_полосы = _ширина(bollinger_bands(scaled, period, Decimal("2")))
    assert _близко_all(исходные_полосы, scaled_полосы, Decimal(0), множитель), row_name
    исходный = atr(_ряд(row_name), period)
    масштабированный = atr(_преобразовать(_ряд(row_name), Decimal(0), множитель), period)
    assert _близко_all(исходный, масштабированный, Decimal(0), множитель), row_name


def _близко_all(
    left: tuple[Decimal | None, ...],
    right: tuple[Decimal | None, ...],
    сдвиг: Decimal,
    множитель: Decimal = Decimal(1),
) -> bool:
    """Поэлементное сравнение «оригинал × множитель + сдвиг» с допуском округления."""
    for a, b in zip(left, right, strict=True):
        if a is None or b is None:
            if a is not b:
                return False
            continue
        if not _близко(a * множитель + сдвиг, b):
            return False
    return True


# --- вырожденные ряды и монотонность --------------------------------------------------


@pytest.mark.parametrize("period", PERIODS)
def test_ровный_ряд_значения_вырождены(period: int) -> None:
    """Одинаковые свечи: средние равны цене, ширина полос ноль, линия `MACD` ноль, `ATR` ноль."""
    цены = _цены("ровный-ряд")
    цена = цены[0]
    sma_row, ema_row = sma(цены, period), ema(цены, period)
    assert all(value == цена for value in sma_row if value is not None)
    assert all(value == цена for value in ema_row if value is not None)
    assert _значения(sma_row), "ровный ряд не дал значений SMA — проверяющий потерял смысл"
    bands = bollinger_bands(цены, period, Decimal("2"))
    assert _значения(bands.middle), "ровный ряд не дал значений полос"
    ширина = _значения(_ширина(bands))
    assert ширина, "ровный ряд не дал ширины полос"
    assert all(значение == Decimal(0) for значение in ширина)
    assert all(value == Decimal(100) for value in rsi(цены, period) if value is not None)
    atr_row = atr(_ряд("ровный-ряд"), period)
    assert all(value == Decimal(0) for value in atr_row if value is not None)
    результат = macd(цены, fast=2, slow=5, signal_period=2)
    assert all(value == Decimal(0) for value in результат.line if value is not None)
    assert all(value == Decimal(0) for value in результат.signal if value is not None)
    assert _значения(результат.signal), "ровный ряд не дал сигнальной линии MACD"


@pytest.mark.parametrize("period", PERIODS)
def test_монотонный_ряд_это_границы_значения_100_и_0(period: int) -> None:
    """Тренд вверх: потерь нет → `RSI = 100`; вниз: приростов нет → `RSI = 0` (`§4.1`)."""
    вверх, вниз = rsi(_цены("только-вверх"), period), rsi(_цены("только-вниз"), period)
    assert _значения(вверх), "ряд только вверх остался без значений RSI"
    assert _значения(вниз), "ряд только вниз остался без значений RSI"
    assert all(value == Decimal(100) for value in вверх if value is not None)
    assert all(value == Decimal(0) for value in вниз if value is not None)


# --- закрытая свеча и отсутствие заглядывания (`AC-market-data-03`) -------------------


def test_префикс_закрытых_свечей_растёт_на_одну_свечу_за_интервал() -> None:
    """Отсечка сдвигается на интервал — в расчёт входит ровно одна новая свеча."""
    ряд = reference_candles(14)
    for index in range(len(ряд)):
        момент = ряд[index].ts + INTERVAL_LENGTH
        assert len(closed_prefix(ряд, interval_length=INTERVAL_LENGTH, now_utc=момент)) == index + 1
    assert len(closed_prefix(ряд, interval_length=INTERVAL_LENGTH, now_utc=CUTOFF)) == len(ряд)


@pytest.mark.parametrize("row_name", _ROW_NAMES)
def test_значения_не_зависят_от_свечей_справа_от_отсечки(row_name: str) -> None:
    """`AC-market-data-03` + `REQ-strategy-ta-01`: хвост ряда правее отсечки на ответ не влияет."""
    ряд = _ряд(row_name)
    for cut in range(1, len(ряд) + 1):
        момент = ряд[cut - 1].ts + INTERVAL_LENGTH
        короткие = closed_prefix(ряд[:cut], interval_length=INTERVAL_LENGTH, now_utc=момент)
        полные = closed_prefix(ряд, interval_length=INTERVAL_LENGTH, now_utc=момент)
        assert полные == короткие, f"{row_name}: отсечка {cut} пустила свечи правее"
        a, b = closes_of(короткие), closes_of(полные)
        for period in PERIODS:
            assert sma(a, period) == sma(b, period)
            assert ema(a, period) == ema(b, period)
            assert rsi(a, period) == rsi(b, period)
            assert bollinger_bands(a, period, Decimal("2")) == bollinger_bands(
                b, period, Decimal(2)
            )
            assert atr(короткие, period) == atr(полные, period)
        for fast, slow, signal_period in MACD_TRIPLES:
            assert macd(a, fast=fast, slow=slow, signal_period=signal_period) == macd(
                b, fast=fast, slow=slow, signal_period=signal_period
            )


@pytest.mark.parametrize("row_name", _ROW_NAMES)
@pytest.mark.parametrize("period", PERIODS)
def test_значения_только_Decimal_и_в_пределах_нормы_точности(row_name: str, period: int) -> None:
    """TZ §15: float для денег запрещён; значение порождено одним контекстом точности.

    Проверка 'isinstance Decimal' — не формальность: float не является Decimal, поэтому
    любая арифметика на float отвергается здесь же, где проверяется длина мантиссы.
    """
    rows: list[tuple[Decimal | None, ...]] = [
        sma(_цены(row_name), period),
        ema(_цены(row_name), period),
        rsi(_цены(row_name), period),
        atr(_ряд(row_name), period),
    ]
    bands = bollinger_bands(_цены(row_name), period, Decimal("2"))
    rows.extend([bands.lower, bands.middle, bands.upper])
    результат = macd(_цены(row_name), fast=3, slow=8, signal_period=3)
    rows.extend([результат.line, результат.signal, результат.histogram])
    for row in rows:
        for value in row:
            if value is None:
                continue
            assert isinstance(value, Decimal), f"{type(value).__name__} вместо Decimal"
            # Значение порождено одним контекстом точности: значащих знаков не больше нормы.
            digits = len(abs(value).as_tuple().digits)
            assert digits <= _NORMA, f"{value}: {digits} значащих знаков"


def test_детерминированность_повторный_вызов_даёт_тот_же_ответ() -> None:
    """`§5.2`: чистые функции — тот же вход даёт то же число, часов и сети в слое нет."""
    for row_name in _ROW_NAMES:
        prices, ряд = _цены(row_name), _ряд(row_name)
        for period in PERIODS:
            assert sma(prices, period) == sma(prices, period)
            assert ema(prices, period) == ema(prices, period)
            assert rsi(prices, period) == rsi(prices, period)
            assert atr(ряд, period) == atr(ряд, period)
            assert bollinger_bands(prices, period, Decimal("2")) == bollinger_bands(
                prices, period, Decimal(2)
            )
        assert macd(prices, fast=5, slow=12, signal_period=6) == macd(
            prices, fast=5, slow=12, signal_period=6
        )


def test_норма_точности_в_пакете_совпадает_с_нормой_проверки() -> None:
    """Если пакет расширит контекст, проверка значащих знаков откажет здесь — с именем числа."""
    assert INDICATOR_PRECISION == _NORMA


def test_длительность_интервала_входит_в_отбор_как_параметр() -> None:
    """`§3.7`: у слоя только длительность; разная длительность — разный отбор на том же ряду."""
    ряд = reference_candles(9)
    момент = ряд[-1].ts + INTERVAL_LENGTH
    assert len(closed_prefix(ряд, interval_length=INTERVAL_LENGTH, now_utc=момент)) == len(ряд)
    assert (
        len(closed_prefix(ряд, interval_length=timedelta(minutes=15), now_utc=момент))
        == len(ряд) - 2
    )
