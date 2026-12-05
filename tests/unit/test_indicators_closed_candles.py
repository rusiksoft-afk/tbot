"""Закрытая свеча и форма отказов индикаторного слоя (`AC-market-data-03`, `REQ-strategy-ta-01`,
`REQ-strategy-engine-03`, задача `T-401`, `ADR-056` п. 7 и п. 8).

Числа индикаторов держит `test_indicators_reference_values`; здесь проверяется то, что не видно
по числам:

* **в расчёт идут только закрытые свечи.** `AC-market-data-03` («незакрытая свеча не попадает в
  индикаторы (тест индикаторного слоя)») и `REQ-strategy-ta-01` («используются только свечи с
  `ts + interval ≤ now_utc`») исполняет одна функция — `series.closed_prefix`, а склейка отбора с
  ценами закрытия — `series.closed_closes`. Разница между «сняли свечу» и «не сняли» видна здесь
  как разность значений: без отбора число поменялось бы, и это единственное, что отличает
  исполненное правило от исполненной вежливости;
* **своего источника времени у слоя нет**: ответ меняется только от параметра `now_utc`, а не от
  часов машины (`TZ` §5: время передаёт `StrategyContext.now_utc`, `§11.2` — тот же порядок у
  бэктеста);
* **форма отказа различает данные и настройку.** `IndicatorInputError` — дефект ряда (пустой ряд,
  `NaN` в цене, наивное время, кривая свеча, переставленные бары), `IndicatorParameterError` —
  дефект окна (`period = 0`, отрицательное `bb_dev`, перевёрнутая пара `ema_fast`/`ema_slow`).
  Отказ обязан называть поле или параметр: по этому слову страница создания стратегии отвечает
  человеку, а не показывает «внутреннюю ошибку»;
* **функции чистые** (`§5.2`): вход не мутируется, повторный вызов даёт тот же ответ.

Ряды свечей общие с остальными проверками — `tests/unit/indicator_rows.py` (один носитель чисел).
"""

from __future__ import annotations

import inspect
from collections.abc import Callable, Sequence
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Final, cast

import pytest

from packages.indicators import (
    IndicatorError,
    IndicatorInputError,
    IndicatorParameterError,
    atr,
    bollinger_bands,
    closed_closes,
    closed_prefix,
    closes_of,
    ema,
    is_closed,
    macd,
    rsi,
    sma,
    true_range,
)
from packages.indicators.series import Candle
from tests.unit.indicator_rows import (
    CUTOFF,
    INTERVAL_LENGTH,
    INTERVAL_NAME,
    candle,
    reference_candles,
    rising_candles,
    sawtooth_candles,
)

_SUT: Final = ("SMA", "EMA", "RSI", "ATR", "BB", "MACD")


def _закрытия(candles: Sequence[Candle], now_utc: datetime = CUTOFF) -> tuple[Decimal, ...]:
    """Единственная склейка, которую разрешает пакет: отбор + цены закрытия."""
    return closed_closes(candles, interval_length=INTERVAL_LENGTH, now_utc=now_utc)


def _все_индикаторы(prices: Sequence[Decimal], candles: Sequence[Candle]) -> dict[str, object]:
    """Один и тот же набор вызовов для сравнения «с отбором / без отбора»."""
    result = macd(prices, fast=5, slow=12, signal_period=6)
    bands = bollinger_bands(prices, 7, Decimal("2"))
    return {
        "SMA": sma(prices, 7),
        "EMA": ema(prices, 7),
        "RSI": rsi(prices, 7),
        "ATR": atr(candles, 7),
        "BB": bands.upper,
        "MACD": result.line,
    }


# --- закрытая свеча: `AC-market-data-03` и `REQ-strategy-ta-01` ------------------------


def test_незакрытая_свеча_AC_market_data_03_не_попадает_в_расчёт() -> None:
    """Свеча с `is_complete = false` исключается, даже если её интервал уже истёк."""
    candles = reference_candles(12)
    last = candles[-1]
    открытая = candle(
        11,
        open_value=Decimal("0.02"),
        high=Decimal("0.05"),
        low=Decimal("0.01"),
        close=Decimal("0.02"),
        is_complete=False,
        ts=last.ts,
    )
    with_open = [*candles[:-1], открытая]
    assert открытая.ts + INTERVAL_LENGTH <= CUTOFF, "проверяющий потерял смысл подмены"
    отобранные = _закрытия(with_open)
    assert len(отобранные) == len(candles) - 1
    assert отобранные == closes_of(candles[:-1])
    # Чувствительность: без отбора последнее значение изменилось бы — значит отбор исполняется.
    assert sma(отобранные, 5) != sma(closes_of(with_open), 5)
    assert sma(отобранные, 7)[-1] == sma(closes_of(candles[:-1]), 7)[-1]
    assert all(value is not None for value in sma(отобранные, 7)[7:])


def test_свеча_снимается_до_конца_своего_интервала_правилом_ts_plus_interval() -> None:
    """`REQ-strategy-ta-01`: `ts + interval ≤ now_utc` — сравнение нестрогое, до конца нет."""
    candles = reference_candles(12)
    last = candles[-1]
    for delta in (timedelta(0), timedelta(milliseconds=1), INTERVAL_LENGTH - timedelta(seconds=1)):
        now_utc = last.ts + delta
        assert not is_closed(last, interval_length=INTERVAL_LENGTH, now_utc=now_utc), delta
        prefix = closed_prefix(candles, interval_length=INTERVAL_LENGTH, now_utc=now_utc)
        assert len(prefix) == len(candles) - 1, f"delta={delta}: свеча попала в расчёт"
        assert prefix[-1] is candles[-2]


def test_на_границе_интервала_свеча_входит_а_на_секунду_раньше_нет() -> None:
    """Граница правила проверена с двух сторон: микросекунда решает."""
    candles = reference_candles(6)
    last = candles[-1]
    момент = last.ts + INTERVAL_LENGTH
    assert is_closed(last, interval_length=INTERVAL_LENGTH, now_utc=момент)
    assert not is_closed(
        last, interval_length=INTERVAL_LENGTH, now_utc=момент - timedelta(microseconds=1)
    )
    assert len(closed_prefix(candles, interval_length=INTERVAL_LENGTH, now_utc=момент)) == len(
        candles
    )


def test_склейка_closed_closes_совпадает_с_отбором_и_ценами_закрытия() -> None:
    """Одна рекомендованная точка входа, второй путь ведёт к тому же ряду цен."""
    candles = reference_candles(15)
    цены = _закрытия(candles)
    assert цены == closes_of(
        closed_prefix(candles, interval_length=INTERVAL_LENGTH, now_utc=CUTOFF)
    )
    assert цены == tuple(candle_row.close for candle_row in candles)


def test_нет_заглядывания_вперёд_значение_не_зависит_от_свечей_справа() -> None:
    """`REQ-strategy-ta-01` в форме задержки: отсёк по баре `k` — хвост правее не влияет."""
    candles = reference_candles(25)
    for cut in range(8, len(candles) + 1):
        now_utc = candles[cut - 1].ts + INTERVAL_LENGTH
        короткая = closed_prefix(candles[:cut], interval_length=INTERVAL_LENGTH, now_utc=now_utc)
        полная = closed_prefix(candles, interval_length=INTERVAL_LENGTH, now_utc=now_utc)
        assert полная == короткая, f"cut={cut}: отбор пустил свечи правее отсечки"
        цены_короткие, цены_полные = closes_of(короткая), closes_of(полная)
        for period in (3, 7):
            assert sma(цены_полные, period) == sma(цены_короткие, period)
            assert ema(цены_полные, period) == ema(цены_короткие, period)
            assert rsi(цены_полные, period) == rsi(цены_короткие, period)
            assert bollinger_bands(цены_полные, period, Decimal("2")) == bollinger_bands(
                цены_короткие, period, Decimal(2)
            )
        assert atr(полная, 7) == atr(короткая, 7)
        assert macd(цены_полные, fast=5, slow=12, signal_period=6) == macd(
            цены_короткие, fast=5, slow=12, signal_period=6
        )


def test_отбор_один_для_всех_индикаторов_и_у_ATR_тоже() -> None:
    """`ATR` читает `close` предыдущей свечи: незакрытая свеча не должна входить и в него."""
    candles = reference_candles(8)
    открытые = [
        candle_row
        if index != len(candles) - 1
        else candle(
            index,
            open_value=candle_row.open,
            high=candle_row.high,
            low=candle_row.low,
            close=candle_row.close,
            is_complete=False,
        )
        for index, candle_row in enumerate(candles)
    ]
    closed = closed_prefix(открытые, interval_length=INTERVAL_LENGTH, now_utc=CUTOFF)
    assert len(closed) == len(candles) - 1
    assert closed == tuple(candles[:-1])
    assert atr(closed, 3)[-1] == atr(candles[:-1], 3)[-1]
    # Первый бар ряда после отбора: сравнения с предыдущим закрытием нет → TR = high − low.
    assert true_range(closed[0], None) == closed[0].high - closed[0].low


def test_пустой_вход_после_отбора_это_отказ_по_данным_а_короткий_ряд_это_ряд_None() -> None:
    """«Данных нет вовсе» и «данных мало» различаются: у короткого ряда значений нет, отказа нет."""
    candles = reference_candles(12)
    assert _закрытия(candles, now_utc=candles[0].ts) == ()
    with pytest.raises(IndicatorInputError) as refusal:
        sma(_закрытия(candles, now_utc=candles[0].ts), 5)
    assert "пустой ряд цен закрытия" in str(refusal.value)
    короткий = closes_of(candles[:3])
    assert all(value is None for value in sma(короткий, 9))
    assert all(value is None for value in rsi(короткий, 9))


def test_последнее_значение_каждого_индикатора_известно_на_последней_закрытой_свече() -> None:
    """Ряд выровнен по входу: значение на баре стоит на своей позиции, а не со сдвигом."""
    candles = reference_candles(20)
    closed = closed_prefix(candles, interval_length=INTERVAL_LENGTH, now_utc=CUTOFF)
    prices = closes_of(closed)
    rows = _все_индикаторы(prices, closed)
    assert set(rows) == set(_SUT)
    for family, row in rows.items():
        values = cast("tuple[Decimal | None, ...]", row)
        assert len(values) == len(prices), family
        assert values[-1] is not None, f"{family}: последней закрытой свече значения не досталось"


# --- порядок ряда и имена интервалов --------------------------------------------------


def test_дубль_или_перестановка_свечей_отклоняются_до_расчёта() -> None:
    """Первичный ключ `candles` (`§4.4`) — `(uid, interval, ts)`: дубль — дефект загрузки.

    Молча проигнорированный дубль удваивает бар в окне, а переставленный бар меняет `TR` и
    сглаживание: числа остаются «правдоподобными», поэтому отказ обязан быть до вычислений.
    """
    candles = reference_candles(5)
    with pytest.raises(IndicatorInputError) as refusal:
        atr([candles[0], candles[0]], 2)
    assert "не позже предыдущей" in str(refusal.value)
    with pytest.raises(IndicatorInputError) as refusal:
        atr([candles[1], candles[0], candles[2]], 2)
    assert "не позже предыдущей" in str(refusal.value)
    with pytest.raises(IndicatorInputError) as refusal:
        closed_prefix([candles[1], candles[0]], interval_length=INTERVAL_LENGTH, now_utc=CUTOFF)
    assert "не позже предыдущей" in str(refusal.value)
    assert sma([Decimal("1"), Decimal("1")], 2)[1] == Decimal(1)


def test_смешанные_интервалы_в_одном_ряду_отклоняются() -> None:
    """Окно «N баров» у рядов разного интервала означает разное время — это дефект вызова."""
    candles = reference_candles(4)
    mixed = [
        candles[0],
        candles[1],
        candle(
            2,
            open_value=candles[2].open,
            high=candles[2].high,
            low=candles[2].low,
            close=candles[2].close,
            interval="15MIN",
        ),
    ]
    with pytest.raises(IndicatorInputError) as refusal:
        atr(mixed, 3)
    text = str(refusal.value)
    assert "смешаны интервалы" in text, text
    assert INTERVAL_NAME in text, text
    assert "15MIN" in text, text


def test_длительность_интервала_приходит_параметром_и_нулевая_отклоняется() -> None:
    """Реестр `§3.7` у `market-data`: здесь длительность — аргумент, и она обязана быть > 0.

    Разные длительности на том же ряду дают разный ответ — значит перевод имени в длительность
    действительно принадлежит вызывающему слою, а не спрятан в этом пакете.
    """
    candles = reference_candles(6)
    for bad in (timedelta(0), timedelta(minutes=-5)):
        with pytest.raises(IndicatorParameterError) as refusal:
            closed_closes(candles, interval_length=bad, now_utc=CUTOFF)
        assert "обязана быть положительной" in str(refusal.value), bad
    момент = candles[-1].ts + timedelta(minutes=10)
    assert len(closed_closes(candles, interval_length=INTERVAL_LENGTH, now_utc=момент)) == 6
    assert (
        len(closed_closes(candles, interval_length=timedelta(minutes=15), now_utc=момент)) == 5
    ), "длительность интервала не повлияла на отбор"


def test_наивное_время_отклоняется_в_свече_и_в_моменте_отсечки() -> None:
    """`TZ` §2.7: моменты времени — UTC с `tzinfo`; наивное время — отказ по данным, а не допущение."""
    with pytest.raises(IndicatorInputError) as refusal:
        candle(
            0,
            open_value=Decimal("1"),
            high=Decimal("2"),
            low=Decimal("0.5"),
            close=Decimal("1.5"),
            ts=CUTOFF.replace(tzinfo=None),
        )
    assert "наивное время недопустимо" in str(refusal.value)
    candles = reference_candles(3)
    with pytest.raises(IndicatorInputError) as refusal:
        closed_prefix(
            candles,
            interval_length=INTERVAL_LENGTH,
            now_utc=CUTOFF.replace(tzinfo=None),
        )
    assert "now_utc обязан быть осознанным" in str(refusal.value)


def test_источника_времени_в_слое_нет_момент_приходит_параметром() -> None:
    """Тот же ряд и разный `now_utc` — разный ответ; своего «сейчас» у слоя нет (`TZ` §5)."""
    candles = reference_candles(12)
    отсечка = candles[4].ts + INTERVAL_LENGTH
    ранние = closed_prefix(candles, interval_length=INTERVAL_LENGTH, now_utc=отсечка)
    поздние = closed_prefix(candles, interval_length=INTERVAL_LENGTH, now_utc=CUTOFF)
    assert len(ранние) == 5
    assert len(поздние) == len(candles)
    assert sma(closes_of(ранние), 3)[-1] == sma(closes_of(candles[:5]), 3)[-1]
    # Свечи правее отсечки существуют (ряд длиннее), но в ответ их нет.
    assert len(candles) > len(ранние)
    assert all(candle_row.ts + INTERVAL_LENGTH <= отсечка for candle_row in ранние)
    assert any(candle_row.ts + INTERVAL_LENGTH > отсечка for candle_row in candles)


# --- форма отказа: данные и настройка -------------------------------------------------


def test_свеча_неправильной_геометрии_отклоняется_с_указанием_причины() -> None:
    """`§4.4`: `high`/`low` накрывают тело свечи; отказ называет поле и момент свечи."""
    with pytest.raises(IndicatorInputError) as refusal:
        candle(
            0, open_value=Decimal("10"), high=Decimal("9"), low=Decimal("11"), close=Decimal("8")
        )
    assert "ниже low" in str(refusal.value)
    with pytest.raises(IndicatorInputError) as refusal:
        candle(
            0, open_value=Decimal("10"), high=Decimal("12"), low=Decimal("11"), close=Decimal("13")
        )
    assert "не накрывают тело свечи" in str(refusal.value)
    with pytest.raises(IndicatorInputError) as refusal:
        candle(
            0,
            open_value=Decimal("10"),
            high=Decimal("12"),
            low=Decimal("8"),
            close=Decimal("10"),
            volume=-1,
        )
    assert "отрицательный объём" in str(refusal.value)
    with pytest.raises(IndicatorInputError) as refusal:
        candle(
            0,
            open_value=Decimal("10"),
            high=Decimal("12"),
            low=Decimal("8"),
            close=Decimal("10"),
            interval="",
        )
    assert "пустое имя интервала" in str(refusal.value)


def test_неконечные_и_не_десятичные_значения_отклоняются_до_вычислений() -> None:
    """`TZ` §15: `float` для денег запрещён; `NaN`/`Inf` отравили бы весь ряд и все сигналы."""
    for bad in (Decimal("NaN"), Decimal("Infinity"), Decimal("-Infinity")):
        with pytest.raises(IndicatorInputError) as refusal:
            candle(0, open_value=bad, high=Decimal("12"), low=Decimal("8"), close=Decimal("10"))
        assert "не конечна" in str(refusal.value), bad
        with pytest.raises(IndicatorInputError) as refusal:
            sma((Decimal("1"), bad), 2)
        assert "не конечна" in str(refusal.value), bad
    with pytest.raises(IndicatorInputError) as refusal:
        candle(
            0,
            open_value=cast("Decimal", 10.5),
            high=Decimal("12"),
            low=Decimal("8"),
            close=Decimal("10"),
        )
    text = str(refusal.value)
    assert "ожидается Decimal" in text, text
    assert "цена open" in text, text
    with pytest.raises(IndicatorInputError) as refusal:
        sma(cast("tuple[Decimal, ...]", (Decimal("1"), 2.0)), 2)
    assert "цена закрытия в позиции 1: ожидается Decimal" in str(refusal.value)
    with pytest.raises(IndicatorInputError) as refusal:
        sma(cast("tuple[Decimal, ...]", (Decimal("1"), "2.0")), 2)
    assert "str" in str(refusal.value)
    with pytest.raises(IndicatorInputError) as refusal:
        candle(
            0,
            open_value=Decimal("10"),
            high=Decimal("12"),
            low=Decimal("8"),
            close=Decimal("10"),
            volume=cast("int", 1.5),
        )
    assert "объём обязан быть целым" in str(refusal.value)


def test_ряд_из_не_свечей_отклоняется_а_не_трескается_в_арифметике() -> None:
    """`ATR` требует `high`/`low`: ряд цен закрытия к нему — отказ по данным с названием причины."""
    prices = (Decimal("1"), Decimal("2"))
    with pytest.raises(IndicatorInputError) as refusal:
        atr(cast("Sequence[Candle]", prices), 2)
    text = str(refusal.value)
    assert "элемент ряда обязан быть Candle" in text, text
    assert "high/low" in text, text


def test_параметры_окна_вне_домена_отклоняются_как_настройка_а_не_как_данные() -> None:
    """`IndicatorParameterError` называет параметр и условие — `REQ-strategy-engine-03`."""
    prices = tuple(Decimal(v) for v in ("1.00", "2.00", "3.00"))
    свечной_ряд = reference_candles(3)
    refusals: list[tuple[str, Callable[[], object], str]] = [
        ("period = 0", lambda: sma(prices, 0), "параметр period обязан быть целым ≥ 1"),
        ("period = −3", lambda: sma(prices, -3), "параметр period обязан быть целым ≥ 1"),
        ("period = True", lambda: ema(prices, True), "параметр period обязан быть целым ≥ 1"),
        (
            "period = 2.5",
            lambda: sma(prices, cast("int", 2.5)),
            "параметр period обязан быть целым ≥ 1",
        ),
        ("rsi period = 0", lambda: rsi(prices, 0), "параметр rsi_period"),
        ("atr period = 0", lambda: atr(свечной_ряд, 0), "параметр atr_period"),
        ("bb_period = 0", lambda: bollinger_bands(prices, 0, Decimal("2")), "bb_period"),
        (
            "bb_dev = −1",
            lambda: bollinger_bands(prices, 2, Decimal("-1")),
            "параметр bb_dev обязан быть ≥ 0",
        ),
        (
            "bb_dev = 2.0",
            lambda: bollinger_bands(prices, 2, cast("Decimal", 2.0)),
            "параметр bb_dev обязан быть Decimal",
        ),
        (
            "bb_dev = NaN",
            lambda: bollinger_bands(prices, 2, Decimal("NaN")),
            "параметр bb_dev не конечен",
        ),
        ("fast = slow", lambda: macd(prices, fast=2, slow=2, signal_period=2), "fast < slow"),
        ("fast > slow", lambda: macd(prices, fast=3, slow=2, signal_period=2), "fast < slow"),
        (
            "signal_period = 0",
            lambda: macd(prices, fast=1, slow=2, signal_period=0),
            "параметр macd.signal обязан быть целым ≥ 1",
        ),
    ]
    for why, call, needle in refusals:
        with pytest.raises(IndicatorParameterError) as refusal:
            call()
        text = str(refusal.value)
        assert needle in text, f"{why}: отказ не содержит {needle!r}: {text}"
        assert "цена закрытия" not in text, f"{why}: отказ параметра спутан с отказом данных"


def test_значения_окна_по_умолчанию_в_слое_нет() -> None:
    """Число окна обязано прийти из `params` стратегии: дефолт дал бы второе число."""
    prices = tuple(Decimal(v) for v in ("1.00", "2.00", "3.00"))
    signatures = [
        inspect.signature(sma),
        inspect.signature(ema),
        inspect.signature(rsi),
        inspect.signature(atr),
        inspect.signature(bollinger_bands),
        inspect.signature(macd),
    ]
    for signature in signatures:
        defaulted = [
            name
            for name, parameter in signature.parameters.items()
            if parameter.default is not inspect.Parameter.empty
        ]
        assert not defaulted, f"{signature}: значения по умолчанию {defaulted}"
    assert sma(prices, 2)[1] == Decimal("1.5")


def test_пустой_вход_отклоняется_как_данные_а_иерархия_отказов_общая() -> None:
    """Вызывающий слой ловит один класс; различие «данные/настройка» остаётся доступным."""
    with pytest.raises(IndicatorInputError) as refusal:
        sma((), 5)
    assert "пустой ряд цен закрытия" in str(refusal.value)
    with pytest.raises(IndicatorInputError) as refusal:
        atr((), 3)
    assert "пустой ряд свечей" in str(refusal.value)
    assert issubclass(IndicatorInputError, IndicatorError)
    assert issubclass(IndicatorParameterError, IndicatorError)
    assert issubclass(IndicatorError, ValueError)


def test_отрицательные_цены_допускаются_это_не_дефект_данных() -> None:
    """`TZ` §5.3 (`price_type=POINT` для срочного рынка и спредов): знак цены не проверяется."""
    свечи = [
        candle(
            0, open_value=Decimal("-5"), high=Decimal("-2"), low=Decimal("-7"), close=Decimal("-2")
        ),
        candle(
            1, open_value=Decimal("-3"), high=Decimal("-1"), low=Decimal("-6"), close=Decimal("-3")
        ),
    ]
    assert sma(closes_of(свечи), 2)[1] == Decimal("-2.5")
    # TR второй: high−low = 5, |−2−(−1)| = 1, |−2−(−6)| = 4 → 5.
    # TR первой — high − low = 5, TR второй — тоже 5, значит ATR2 = (5 + 5)/2 = 5.
    assert true_range(свечи[1], свечи[0].close) == Decimal("5")
    assert true_range(свечи[0], None) == Decimal("5")
    assert atr(свечи, 2)[1] == Decimal("5")
    for value in rsi(closes_of(свечи), 1):
        assert value is None or Decimal(0) <= value <= Decimal(100)


# --- чистота ---------------------------------------------------------------------------


def test_функции_не_мутируют_вход_и_детерминированы() -> None:
    """`§5.2`: «чистые функции». Вход обязан остаться прежним, а ответ — повторимым."""
    свечи = sawtooth_candles(18)
    цены = list(_закрытия(свечи))
    цены_копия, свечи_копия = list(цены), list(свечи)
    sma(цены, 5)
    ema(цены, 5)
    rsi(цены, 5)
    bollinger_bands(цены, 5, Decimal("2"))
    macd(цены, fast=3, slow=8, signal_period=4)
    closed_prefix(свечи, interval_length=INTERVAL_LENGTH, now_utc=CUTOFF)
    closed_closes(свечи, interval_length=INTERVAL_LENGTH, now_utc=CUTOFF)
    atr(свечи, 5)
    assert цены == цены_копия, "функция изменила входной ряд цен"
    assert свечи == свечи_копия, "функция изменила входной свечной ряд"
    assert sma(цены, 5) == sma(цены, 5)
    assert atr(свечи, 5) == atr(свечи, 5)
    assert rsi(цены, 5) == rsi(цены, 5)
    assert bollinger_bands(цены, 5, Decimal("2")) == bollinger_bands(цены, 5, Decimal(2))
    assert macd(цены, fast=3, slow=8, signal_period=4) == macd(
        цены, fast=3, slow=8, signal_period=4
    )


def test_вырожденные_ряды_не_ломают_отбор_и_не_дают_значений_из_ниоткуда() -> None:
    """Одна свеча, ряд только вверх, пила: отбор и окна отрабатывают без исключений."""
    одна = reference_candles(1)
    assert _закрытия(одна) == (одна[0].close,)
    assert all(value is None for value in sma(_закрытия(одна), 2))
    вверх = _закрытия(rising_candles(12))
    assert all(value == Decimal(100) for value in rsi(вверх, 5) if value is not None)
    пила = sawtooth_candles(12)
    assert len(_закрытия(пила)) == 12
    assert all(value is not None for value in atr(пила, 3)[2:])
