"""Свойства индикаторного слоя (`TZ` §5.3, `AC-market-data-03` (3), `REQ-strategy-ta-01`,
`REQ-strategy-ta-02`, задача `T-401`, `ADR-056` п. 6 с **поправкой 1**).

Числовые эталоны — в `tests/unit/test_indicators_reference_values`, закрытая свеча и отказы —
в `tests/unit/test_indicators_closed_candles`. Здесь проверяются свойства, которые нельзя
выразить одним числом: границы значений (`§5.3`: `RSI` в процентах, `ATR` в деньгах), выравнивание
ряда, длина прогрева, инвариантность к сдвигу и масштабу цен, вырожденные ряды и отсутствие
заглядывания вперёд (`REQ-strategy-ta-01`, `AC-market-data-03`).

Замысел проверки: **ряды даёт собственный seeded-генератор** (`ADR-056` поправка 1, решение
заказчика `own_seeded_generator`, носитель — `tests/unit/property/row_generator.py`). Прежнее
ослабление «покрытие фиксировано замкнутым перечнем `ROWS`/`PERIODS`, новый ряд добавляется
строкой» **снято**: к закрытым рядам и окнам добавлены ряды и окна генератора, которых перечень
раньше не содержал, а граница числа прогонов на кресте «ряд × окно» — `PROPERTY_CASE_BOUND`, и
её вместе с семенем-фикстурой печатает сам прогон (`run_banner` → заголовок сессии pytest).
`hypothesis` по-прежнему нет: новой зависимости срез не заводил.

Отличия от генератора гипотез названы прямо (`ADR-056` поправка 1 п. 3):

* **нет редукции контрпримеров (`shrinking`)**: отказ печатается полным случаем — рядом из
  34…60 свечей и всем окном, — а не минимальным контрпримером;
* **нет поиска примеров «до первого отказа»**: множество прогонов ограничено закрытым перечнем
  форм и границей пар, и это число названо в заголовке прогона;
* воспроизводимость держит не «зерно прогона», а фикстуру `SEED`, отдельное зерно на случай и
  записанный `sha256`-отпечаток всех рядов (отпечаток сверяет контракт).

Форма каждого случая проверена **дважды**: генератор перерисовывает случай, пока его описание
не сойдётся (`row_generator.СЛУЧАИ`), и файл свойств утверждает то же самое своим независимым
предикатом (`ФОРМЫ_СЛУЧАЕВ` ниже). Двойная запись намеренна (`ADR-056` поправка 1 п. 6): если
генератор начнёт выдавать монотонный ряд под именем «пила», откажет независимая половина, а не
подстроенная.

Сдвиг и масштаб сравниваются с допуском: арифметика слоя — 28 значащих знаков
(`ROUND_HALF_EVEN`), точная алгебра говорит о равенстве, а разность появляется только из
округления последнего разряда. Относительный допуск `1e-18` примерно на восемь порядков меньше
любого реального дефекта и на восемь порядков больше машинного шума.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import timedelta
from decimal import Decimal
from itertools import pairwise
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
    reference_candles,
)
from tests.unit.property.row_generator import (
    BB_DEVS_ALL,
    CASES,
    FINGERPRINT,
    MACD_TRIPLES_ALL,
    PERIODS_ALL,
    PERIODS_CLOSED,
    PERIODS_GENERATED,
    PROPERTY_CASE_BOUND,
    ROW_NAMES_ALL,
    ROWS_ALL,
    ROWS_CLOSED,
    ROWS_GENERATED,
    ОКНА_СЛУЧАЕВ,
    ПАРЫ_МОНОТОННЫХ,
    ФОРМЫ_РОВНЫЕ,
    build_case,
    fingerprint,
)

#: Норма точности из TZ §5.3 (ADR-056 п. 5): число закреплено здесь, а не читается из
#: пакета, иначе проверка «значащих знаков не больше нормы» стала бы самоутверждением.
_NORMA: Final = 28

#: Наборы параметров свойств. Имена объединённых констант — часть контракта:
#: `tests/contract/test_indicator_property_generator.py` читает дерево этого файла и требует,
#: чтобы декораторы ссылались именно на них, а не на закрытые `ROWS_CLOSED`/`PERIODS_CLOSED`.
_ROW_NAMES: Final[tuple[str, ...]] = ROW_NAMES_ALL
_PERIODS: Final[tuple[int, ...]] = PERIODS_ALL


# --- вспомогательные функции -------------------------------------------------------------


def _ряд(name: str) -> tuple[Candle, ...]:
    return ROWS_ALL[name]


def _цены(name: str) -> tuple[Decimal, ...]:
    return closes_of(_ряд(name))


def _допуск(value: Decimal) -> Decimal:
    """Относительный допуск сравнения: шум округления 28-значной арифметики."""
    return Decimal(1).scaleb(-18) * max(Decimal(1), abs(value))


def _близко(left: Decimal | None, right: Decimal | None) -> bool:
    if left is None or right is None:
        return left is None and right is None
    return abs(left - right) <= _допуск(max(left, right, key=abs))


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


def _преобразовать(ряд: tuple[Candle, ...], сдвиг: Decimal, множитель: Decimal) -> list[Candle]:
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


def _шаги(ряд: tuple[Candle, ...]) -> list[Decimal]:
    """Приращения цен закрытия: один разбор для независимых проверок формы."""
    return [позже.close - раньше.close for раньше, позже in pairwise(ряд)]


def _true_range(ряд: tuple[Candle, ...]) -> list[Decimal]:
    """`TR` по определению `§11.2`: первой свечой — `high − low`, дальше — максимум трёх членов.

    Расчёт независимый от слоя: `ATR` ряда генератора сравнивается именно с ним, потому что
    эталонные разборы вручную сделаны на рядах закрытого перечня, а ряд генератора обязан
    держать то же правило на незнакомых числах.
    """
    значения: list[Decimal] = []
    предыдущее_закрытие: Decimal | None = None
    for свеча in ряд:
        if предыдущее_закрытие is None:
            значения.append(свеча.high - свеча.low)
        else:
            значения.append(
                max(
                    свеча.high - свеча.low,
                    abs(предыдущее_закрытие - свеча.high),
                    abs(предыдущее_закрытие - свеча.low),
                )
            )
        предыдущее_закрытие = свеча.close
    return значения


# --- границы значений (`TZ` §5.3) -------------------------------------------------------


@pytest.mark.parametrize("row_name", _ROW_NAMES)
@pytest.mark.parametrize("period", _PERIODS)
def test_RSI_в_процентах_и_в_границах_0_100(row_name: str, period: int) -> None:
    """`§5.3`: `RSI` — проценты; выход за `[0, 100]` означал бы ошибку сглаживания Уайлдера."""
    for value in rsi(_цены(row_name), period):
        if value is None:
            continue
        assert Decimal(0) <= value <= Decimal(100), f"{row_name}: {value} вне процентов"


@pytest.mark.parametrize("row_name", _ROW_NAMES)
@pytest.mark.parametrize("period", _PERIODS)
def test_SMA_лежит_в_диапазоне_окна(row_name: str, period: int) -> None:
    prices = _цены(row_name)
    for index, value in enumerate(sma(prices, period)):
        if value is None:
            continue
        window = prices[index - period + 1 : index + 1]
        lo, hi = min(window), max(window)
        assert lo - _допуск(hi) <= value <= hi + _допуск(hi), f"{row_name}: окно {index}"


@pytest.mark.parametrize("row_name", _ROW_NAMES)
@pytest.mark.parametrize("period", _PERIODS)
def test_ATR_в_деньгах_не_отрицателен_и_не_больше_размаха_ряда(row_name: str, period: int) -> None:
    """`§5.3`: `ATR` — в деньгах инструмента; максимум любой `TR` — размах всего ряда."""
    ряд = _ряд(row_name)
    размах = max(candle_row.high for candle_row in ряд) - min(candle_row.low for candle_row in ряд)
    for value in atr(ряд, period):
        if value is None:
            continue
        assert Decimal(0) <= value <= размах + _допуск(размах), f"{row_name}: {value}"


@pytest.mark.parametrize("row_name", _ROW_NAMES)
@pytest.mark.parametrize("period", _PERIODS)
@pytest.mark.parametrize("bb_dev", BB_DEVS_ALL)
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
@pytest.mark.parametrize("triple", MACD_TRIPLES_ALL)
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


# --- выравнивание и длина прогрева ------------------------------------------------------


@pytest.mark.parametrize("row_name", _ROW_NAMES)
@pytest.mark.parametrize("period", _PERIODS)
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
@pytest.mark.parametrize("period", _PERIODS)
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


@pytest.mark.parametrize("row_name", _ROW_NAMES)
@pytest.mark.parametrize("triple", MACD_TRIPLES_ALL)
def test_прогрев_MACD_равен_сумме_двух_окон(row_name: str, triple: tuple[int, int, int]) -> None:
    """Линия — с `ema_slow-1`, сигнальная — ещё через `macd_signal-1` (`REQ-strategy-ta-02`).

    Проверка идeт по всем рядам, а не по одному эталонному: длины рядов генератора разные, и
    разогрев обязан зависеть от окна, а не от ряда.
    """
    fast, slow, signal_period = triple
    цены = _цены(row_name)
    результат = macd(цены, fast=fast, slow=slow, signal_period=signal_period)
    assert _первое_значение(результат.line) == slow - 1
    assert _первое_значение(результат.signal) == slow + signal_period - 2
    assert _первое_значение(результат.histogram) == slow + signal_period - 2
    assert len(результат.line) == len(результат.signal) == len(результат.histogram) == len(цены)


# --- инвариантность к сдвигу и масштабу --------------------------------------------------


@pytest.mark.parametrize("row_name", _ROW_NAMES)
@pytest.mark.parametrize("period", _PERIODS)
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
@pytest.mark.parametrize("period", _PERIODS)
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


# --- вырожденные ряды и монотонность ----------------------------------------------------


@pytest.mark.parametrize("row_name", ФОРМЫ_РОВНЫЕ)
@pytest.mark.parametrize("period", _PERIODS)
def test_ровный_ряд_значения_вырождены(row_name: str, period: int) -> None:
    """Одинаковые свечи: средние равны цене, ширина полос ноль, линия `MACD` ноль, `ATR` ноль.

    Ряд закрытого перечня (`ровный-ряд`, цена 12.50) и ряд генератора на **другой** цене:
    вырожденный вход обязан держать границы не только на знакомом числе.
    """
    цены = _цены(row_name)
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
    atr_row = atr(_ряд(row_name), period)
    assert all(value == Decimal(0) for value in atr_row if value is not None)
    результат = macd(цены, fast=2, slow=5, signal_period=2)
    assert all(value == Decimal(0) for value in результат.line if value is not None)
    assert all(value == Decimal(0) for value in результат.signal if value is not None)
    assert _значения(результат.signal), "ровный ряд не дал сигнальной линии MACD"


@pytest.mark.parametrize("пара", ПАРЫ_МОНОТОННЫХ)
@pytest.mark.parametrize("period", _PERIODS)
def test_монотонный_ряд_это_границы_значения_100_и_0(пара: tuple[str, str], period: int) -> None:
    """Тренд вверх: потерь нет → `RSI = 100`; вниз: приростов нет → `RSI = 0` (`§4.1`).

    Пары замкнуты: закрытая пара рядов и пара генератора со случайными неровными шагами.
    """
    вверх_имя, вниз_имя = пара
    вверх, вниз = rsi(_цены(вверх_имя), period), rsi(_цены(вниз_имя), period)
    assert _значения(вверх), f"ряд {вверх_имя} остался без значений RSI"
    assert _значения(вниз), f"ряд {вниз_имя} остался без значений RSI"
    assert all(value == Decimal(100) for value in вверх if value is not None)
    assert all(value == Decimal(0) for value in вниз if value is not None)


# --- закрытая свеча и отсутствие заглядывания (`AC-market-data-03`) ----------------------


def test_префикс_закрытых_свечей_растёт_на_одну_свечу_за_интервал() -> None:
    """Отсечка сдвигается на интервал — в расчёт входит ровно одна новая свеча."""
    ряд = reference_candles(14)
    for index in range(len(ряд)):
        момент = ряд[index].ts + INTERVAL_LENGTH
        assert len(closed_prefix(ряд, interval_length=INTERVAL_LENGTH, now_utc=момент)) == index + 1
    assert len(closed_prefix(ряд, interval_length=INTERVAL_LENGTH, now_utc=CUTOFF)) == len(ряд)


@pytest.mark.parametrize("row_name", _ROW_NAMES)
def test_значения_не_зависят_от_свечей_справа_от_отсечки(row_name: str) -> None:
    """`AC-market-data-03` + `REQ-strategy-ta-01`: хвост ряда правее отсечки на ответ не влияет.

    Отсечки идут через каждую свечу для ряда в 30 баров и через `длина // 30` для более длинного
    ряда генератора: число пар «отсечка × окно» остаётся того же порядка, что у закрытого
    перечня, и покрытие не разрастается квадратно от числа случаев.
    """
    ряд = _ряд(row_name)
    шаг = max(1, len(ряд) // 30)
    for cut in range(1, len(ряд) + 1, шаг):
        момент = ряд[cut - 1].ts + INTERVAL_LENGTH
        короткие = closed_prefix(ряд[:cut], interval_length=INTERVAL_LENGTH, now_utc=момент)
        полные = closed_prefix(ряд, interval_length=INTERVAL_LENGTH, now_utc=момент)
        assert полные == короткие, f"{row_name}: отсечка {cut} пустила свечи правее"
        a, b = closes_of(короткие), closes_of(полные)
        for period in _PERIODS:
            assert sma(a, period) == sma(b, period)
            assert ema(a, period) == ema(b, period)
            assert rsi(a, period) == rsi(b, period)
            assert bollinger_bands(a, period, Decimal("2")) == bollinger_bands(
                b, period, Decimal(2)
            )
            assert atr(короткие, period) == atr(полные, period)
        for fast, slow, signal_period in MACD_TRIPLES_ALL:
            assert macd(a, fast=fast, slow=slow, signal_period=signal_period) == macd(
                b, fast=fast, slow=slow, signal_period=signal_period
            )


@pytest.mark.parametrize("row_name", _ROW_NAMES)
@pytest.mark.parametrize("period", _PERIODS)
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
        for period in _PERIODS:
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


# --- воспроизводимость генератора рядов (`ADR-056` поправка 1) ---------------------------


def test_генератор_детерминирован_случай_не_зависит_от_порядка_объявления() -> None:
    """Тот же случай при повторной сборке даёт те же ряды, и порядок перечня на них не влияет.

    Три признака одного правила: повторная сборка случая равна собранному при импорте (значит,
    состояние генератора не переносится между случаями); два независимых вызова сборки равны
    между собой (значит, посев не «общий на прогон»); сборка в обратном порядке перечня равна
    сборке в прямом (значит, зерно случая не зависит от соседей).
    """
    for имя, собранный in CASES.items():
        заново = build_case(имя)
        assert заново == собранный, f"случай {имя}: повторная сборка разошлась"
        assert build_case(имя) == build_case(имя), f"случай {имя}: два вызова разошлись"
        assert len(заново.свечи) == len(собранный.свечи)
    обратный = {имя: build_case(имя) for имя in reversed(list(CASES))}
    for имя, собранный in CASES.items():
        assert обратный[имя] == собранный, f"случай {имя}: ряд зависит от порядка перечня"


def test_отпечаток_рядов_не_меняется_при_повторной_сборке() -> None:
    """`sha256` по всем рядам — второй признак детерминизма: он держит все числа сразу.

    Литерал отпечатка живёт в контракте `tests/contract/test_indicator_property_generator.py`
    и тем самым сверяется **между процессами** (dev-машина и CI). Здесь проверяется, что
    повторная сборка тех же случаев даёт тот же отпечаток внутри прогона.
    """
    assert fingerprint(build_case(имя) for имя in CASES) == FINGERPRINT


def test_наборы_параметров_объединённые_и_не_сжались_до_закрытого_перечня() -> None:
    """Свойства видят объединение закрытых рядов и рядов генератора, а не только перечень.

    Держит сам факт «ослабление снято»: если правка вернёт параметризацию к закрытым
    `ROWS_CLOSED`/`PERIODS_CLOSED`, краснеет и здесь (число пар перестаёт равняться границе),
    и в контракте (декораторы обязаны ссылаться на объединённые константы).
    """
    ожидаемые_ряды = tuple(ROWS_CLOSED) + tuple(ROWS_GENERATED)
    ожидаемые_окна = PERIODS_CLOSED + PERIODS_GENERATED
    assert ожидаемые_ряды == ROW_NAMES_ALL
    assert ожидаемые_окна == PERIODS_ALL
    assert set(ROWS_CLOSED) & set(ROWS_GENERATED) == set()
    assert set(PERIODS_CLOSED) & set(PERIODS_GENERATED) == set()
    assert len(ROWS_GENERATED) == len(CASES) > 0
    assert len(PERIODS_GENERATED) > 0
    граница_пар = len(ROW_NAMES_ALL) * len(PERIODS_ALL)
    граница_закрытого_перечня = len(ROWS_CLOSED) * len(PERIODS_CLOSED)
    assert граница_пар == PROPERTY_CASE_BOUND
    assert граница_закрытого_перечня < PROPERTY_CASE_BOUND


@pytest.mark.parametrize("имя_случая", tuple(ROWS_GENERATED))
def test_сгенерированный_ряд_вне_закрытого_перечня_по_имени_длине_и_содержимому(
    имя_случая: str,
) -> None:
    """Ряд случая отличается от закрытых рядов и именем, и рядом цен закрытий, и длиной.

    Имя без отличия по содержимому было бы обманкой: «ряды вне перечня» означают, что свойства
    видят числа, которых в закрытых рядах не было.
    """
    assert имя_случая not in ROWS_CLOSED
    ряд = ROWS_GENERATED[имя_случая]
    assert ряд == CASES[имя_случая].свечи
    for имя_закрытого, закрытый_ряд in ROWS_CLOSED.items():
        assert closes_of(ряд) != closes_of(закрытый_ряд), f"{имя_случая} совпал с {имя_закрытого}"
    assert len(ряд) != 30, f"{имя_случая}: длина ряда та же, что у закрытых рядов"
    чужие_цены = {свеча.close for закрытый_ряд in ROWS_CLOSED.values() for свеча in закрытый_ряд}
    цены_случая = {свеча.close for свеча in ряд}
    новые = цены_случая - чужие_цены
    assert новые, f"{имя_случая}: цены ряда — подмножество цен закрытых рядов"
    assert len(новые) >= max(1, len(цены_случая) // 3), f"{имя_случая}: новых цен слишком мало"


@pytest.mark.parametrize("имя_случая", tuple(ОКНА_СЛУЧАЕВ))
def test_окно_случая_вне_закрытого_перечня_и_разогрев_успевает_появиться(
    имя_случая: str,
) -> None:
    """Окно случая — число, которого закрытый перечень окон не содержало, и оно законное."""
    окно = ОКНА_СЛУЧАЕВ[имя_случая]
    assert окно not in PERIODS_CLOSED, f"{имя_случая}: окно {окно} снова из закрытого перечня"
    длина = CASES[имя_случая].длина
    assert 2 <= окно <= длина - 2, f"{имя_случая}: окно {окно} не влезает в ряд {длина}"
    цены = _цены(имя_случая)
    assert len(_значения(sma(цены, окно))) == длина - окно + 1
    assert _первое_значение(rsi(цены, окно)) == окно
    assert _первое_значение(ema(цены, окно)) == окно - 1


# --- независимые предикаты форм случаев --------------------------------------------------


def _предикат_блуждание(ряд: tuple[Candle, ...]) -> bool:
    шаги = _шаги(ряд)
    return (
        sum(1 for шаг in шаги if шаг > 0) >= 5
        and sum(1 for шаг in шаги if шаг < 0) >= 5
        and all(abs(шаг) <= Decimal("1.6") for шаг in шаги)
    )


def _предикат_флэт_со_всплесками(ряд: tuple[Candle, ...]) -> bool:
    шаги = _шаги(ряд)
    всплески = sum(1 for шаг in шаги if abs(шаг) >= Decimal("3.0"))
    мелкие = sum(1 for шаг in шаги if abs(шаг) <= Decimal("0.06"))
    return всплески >= 2 and мелкие >= len(шаги) * 8 // 10


def _предикат_нисходящий(ряд: tuple[Candle, ...]) -> bool:
    шаги = _шаги(ряд)
    return (
        ряд[-1].close - ряд[0].close <= Decimal("-3.0") and sum(1 for шаг in шаги if шаг > 0) >= 3
    )


def _амплитуды(ряд: tuple[Candle, ...]) -> tuple[Decimal, Decimal, Decimal]:
    """Максимумы модуля шага по трети ряда: способ задать убывание и нарастание амплитуды."""
    шаги = _шаги(ряд)
    треть = len(шаги) // 3
    первая = max((abs(шаг) for шаг in шаги[:треть]), default=Decimal(0))
    вторая = max((abs(шаг) for шаг in шаги[треть : 2 * треть]), default=Decimal(0))
    третья = max((abs(шаг) for шаг in шаги[2 * треть :]), default=Decimal(0))
    return первая, вторая, третья


def _предикат_затухание(ряд: tuple[Candle, ...]) -> bool:
    первая, вторая, третья = _амплитуды(ряд)
    return первая > вторая and вторая >= третья and третья <= Decimal("0.15")


def _предикат_нарастание(ряд: tuple[Candle, ...]) -> bool:
    первая, вторая, третья = _амплитуды(ряд)
    return первая <= Decimal("0.15") and третья > вторая and вторая >= первая


def _предикат_гэпы(ряд: tuple[Candle, ...]) -> bool:
    return any(abs(шаг) >= Decimal("4.0") for шаг in _шаги(ряд))


def _предикат_нули_в_объёмах(ряд: tuple[Candle, ...]) -> bool:
    нули = sum(1 for свеча in ряд if свеча.volume == 0)
    значимые = sum(1 for свеча in ряд if свеча.volume > 0)
    return нули >= 3 and значимые >= 3


def _предикат_цены_через_ноль(ряд: tuple[Candle, ...]) -> bool:
    закрытия = [свеча.close for свеча in ряд]
    return min(закрытия) < 0 < max(закрытия)


def _предикат_дрейф_туда_обратно(ряд: tuple[Candle, ...]) -> bool:
    закрытия = [свеча.close for свеча in ряд]
    итог = abs(закрытия[-1] - закрытия[0])
    размах = max(закрытия) - min(закрытия)
    return итог <= Decimal("1.0") and размах >= Decimal("4.0")


def _предикат_короткий_ряд(ряд: tuple[Candle, ...]) -> bool:
    return len(ряд) == 34


def _предикат_ровный_ряд(ряд: tuple[Candle, ...]) -> bool:
    однообразно = all(свеча.open == свеча.high == свеча.low == свеча.close for свеча in ряд)
    return однообразно and ряд[0].close != Decimal("12.50")


def _предикат_строго_вверх(ряд: tuple[Candle, ...]) -> bool:
    шаги = _шаги(ряд)
    return all(шаг > 0 for шаг in шаги) and len(set(шаги)) >= 2


def _предикат_строго_вниз(ряд: tuple[Candle, ...]) -> bool:
    шаги = _шаги(ряд)
    return all(шаг < 0 for шаг in шаги) and len(set(шаги)) >= 2


#: Независимая половина проверки формы (`ADR-056` поправка 1 п. 6): файл свойств утверждает то
#: же про ряд своим предикатом, не обращаясь к предикату генератора. Если ряд перестанет быть
#: похож на своё имя, отказ будет здесь, а не «тихая подмена» внутри генератора.
ФОРМЫ_СЛУЧАЕВ: Final[dict[str, Callable[[tuple[Candle, ...]], bool]]] = {
    "блуждание-со-слабым-дрейфом": _предикат_блуждание,
    "флэт-со-всплесками": _предикат_флэт_со_всплесками,
    "нисходящий-с-отскоками": _предикат_нисходящий,
    "затухающая-волатильность": _предикат_затухание,
    "растущая-волатильность": _предикат_нарастание,
    "гэпы-и-разрывы": _предикат_гэпы,
    "нулевые-объёмы-вперемешку": _предикат_нули_в_объёмах,
    "цены-через-ноль": _предикат_цены_через_ноль,
    "дрейф-в-обе-стороны": _предикат_дрейф_туда_обратно,
    "короткий-ряд-у-границы-окна": _предикат_короткий_ряд,
    "ровный-ряд-на-другой-цене": _предикат_ровный_ряд,
    "только-вверх-с-неравными-шагами": _предикат_строго_вверх,
    "только-вниз-с-неравными-шагами": _предикат_строго_вниз,
}


def test_перечень_форм_случаев_совпадает_с_перечнем_генератора() -> None:
    """Ни форма без случая, ни случай без формы: перечни обязаны совпадать."""
    assert set(ФОРМЫ_СЛУЧАЕВ) == set(ROWS_GENERATED)
    assert len(ФОРМЫ_СЛУЧАЕВ) == len(ROWS_GENERATED)


@pytest.mark.parametrize("имя_случая", sorted(ФОРМЫ_СЛУЧАЕВ))
def test_форма_случая_подтверждена_независимым_предикатом(имя_случая: str) -> None:
    """Каждый случай держит форму, которую обещает его имя — по проверке самого файла свойств."""
    ряд = ROWS_GENERATED[имя_случая]
    assert ФОРМЫ_СЛУЧАЕВ[имя_случая](ряд), f"{имя_случая}: ряд не похож на своё описание"


@pytest.mark.parametrize("имя_случая", sorted(ФОРМЫ_СЛУЧАЕВ))
def test_слой_принимает_ряд_случая_и_считает_его_без_отказа(имя_случая: str) -> None:
    """Отказ на законной форме — не выход: все семейства считают ряд случая до конца.

    `ATR` сверяется с независимым разбором `TR` (три слагаемых `§11.2`): среднее Уайлдера не
    может выйти за минимум и максимум `TR` того же ряда. На рядах генератора этот разбор
    раньше не исполнялся — эталонные разборы вручную сделаны на рядах закрытого перечня.
    """
    ряд = ROWS_GENERATED[имя_случая]
    цены = closes_of(ряд)
    окно = ОКНА_СЛУЧАЕВ[имя_случая]
    for название, row in (
        ("SMA", sma(цены, окно)),
        ("EMA", ema(цены, окно)),
        ("RSI", rsi(цены, окно)),
        ("ATR", atr(ряд, окно)),
        ("BB", bollinger_bands(цены, окно, Decimal("1.5")).middle),
    ):
        assert len(row) == len(цены), f"{имя_случая}: {название} не выровнен по входу"
        assert _значения(row), f"{имя_случая}: {название} не дало ни одного значения"
    разброс = _true_range(ряд)
    нижняя, верхняя = min(разброс), max(разброс)
    for значение in _значения(atr(ряд, окно)):
        assert (
            нижняя - _допуск(верхняя) <= значение <= верхняя + _допуск(верхняя)
        ), f"{имя_случая}: ATR {значение} вне диапазона независимых TR"
    тело = max(abs(свеча.close - свеча.open) for свеча in ряд)
    assert верхняя >= тело, f"{имя_случая}: разбор TR не накрыл тело свечи"
