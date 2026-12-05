"""Индикаторы: чистые функции по закрытым свечам без сети и БД
(`CAPABILITY_MAP` №3, `TZ` §5.2, `ADR-056`, задача `T-401`).

Пакет отвечает на один вопрос: «каково значение индикатора на этом баре». Набор — ровно шесть
семейств, названных `TZ` §5.2 («SMA, EMA, RSI (Уайлдер), MACD, ATR, Bollinger Bands»): реестр
`INDICATOR_FAMILIES`, spelling-соответствие `FAMILY_TZ_SPELLINGS` и привязка параметров окон
`WINDOW_PARAMS` сверяются с текстом ТЗ в обе стороны контрактом
`tests/contract/test_indicators_contract.py`, поэтому «добавить свой индикатор» или «привязать
параметр окна к другому семейству» красят CI, а не остаются зелёными.

Что закреплено пакетом:

1. **Чистые функции.** Ни сети, ни БД, ни журнала, ни метрологии, ни стенных часов: значение
   зависит только от переданных свечей, окна и момента «сейчас» (он приходит параметром —
   `REQ-strategy-ta-01`, `TZ` §5: время передаёт `StrategyContext.now_utc`). Отсюда же
   совместимость боя и бэктеста: `REQ-arch-03` требует один код стратегии для бэктеста и боя,
   и общая у них часть — именно эта математика.
2. **Только закрытые свечи.** `AC-market-data-03` («незакрытая свеча не попадает в индикаторы
   (тест индикаторного слоя)») и `REQ-strategy-ta-01` («используются только свечи с
   `ts + interval ≤ now_utc`») исполняет `series.closed_prefix`, а склейка отбора с ценами
   закрытия — `series.closed_closes` (одна рекомендованная точка входа: забить отбор руками
   стало бы тихой ошибкой вызова, а не отказом). Второй путь к ценам закрытия в пакете один —
   `series.closes_of` от уже отобранного ряда.
3. **Выровненный ряд с `None` вместо разогрева.** `Series` из `series.py`: «значения ещё нет»
   отличается от «значение ноль», а «данных мало» отличается от «данных нет вовсе»
   (`first_defined_index`).
4. **Реестр закрыт, значений окон по умолчанию нет.** Числа окон приходят из `params` стратегии
   (`REQ-strategy-engine-03`: неизвестный параметр — ошибка создания, а не «игнорируем»).

Чего здесь сознательно нет (границы, а не недоделка):

- **сверки с расчётным эндпоинтом брокера** — второй половины `T-401` здесь нет и подмены
  заглушкой тоже нет (`TZ` §5.2 называет эту сверку опциональной; её название, порог
  относительного расхождения и текст алерта — в цитате ТЗ, а здесь они не заведены, чтобы у
  числа не появилось второго носителя раньше источника). Основание: клиента брокера нет
  (`ADR-054`: новая зависимость и новый исходящий адрес — позиция `docs/HANDOFF.md §4`), и нет
  образа ответов, из которого сверка взяла бы сравниваемые числа. Название эндпоинта, порог и
  имя проверки из `tasks/todo.md` названы `ADR-056` п. 11 и держатся пробой: любое упоминание
  серверной сверки в этом пакете и файл-«кросс-чек» красят CI;
- **стратегий и их правил входа** — `mode`, `stop_loss_pct`, `risk_per_trade_pct` относятся к
  `strategy-ta` (`T-405`), `pause_rsi_low/high` — к `strategy-grid` (`T-404`);
- **реестра имён интервалов** (`TZ` §3.7) — он у `market-data`, здесь длительность приходит
  параметром `interval_length`;
- **свечных отношений БД и загрузчика истории** — `T-204`/`T-206`, ревизий Alembic этот срез
  не заводил (голова `0008`, `ADR-051`);
- **инкрементальных пересчётов «на один бар»**: профиль `TZ §14` (2 vCPU) этого не требует, а
  цена — второй путь расчёта того же значения, расходящийся с первым.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Final

from packages.indicators.averages import (
    Bands,
    Macd,
    bollinger_bands,
    ema,
    macd,
    sma,
)
from packages.indicators.oscillators import RSI_MAX, RSI_MIN, rsi, rsi_value
from packages.indicators.series import (
    INDICATOR_PRECISION,
    Candle,
    IndicatorError,
    IndicatorInputError,
    IndicatorParameterError,
    Series,
    closed_closes,
    closed_prefix,
    closes_of,
    defined_values,
    first_defined_index,
    is_closed,
)
from packages.indicators.volatility import atr, true_range

__all__ = [
    "FAMILY_IMPLEMENTATIONS",
    "FAMILY_TZ_SPELLINGS",
    "INDICATOR_FAMILIES",
    "INDICATOR_FUNCTIONS",
    "INDICATOR_PRECISION",
    "RSI_MAX",
    "RSI_MIN",
    "WINDOW_PARAMS",
    "Bands",
    "Candle",
    "IndicatorError",
    "IndicatorInputError",
    "IndicatorParameterError",
    "Macd",
    "Series",
    "atr",
    "bollinger_bands",
    "closed_closes",
    "closed_prefix",
    "closes_of",
    "defined_values",
    "ema",
    "first_defined_index",
    "is_closed",
    "macd",
    "rsi",
    "rsi_value",
    "sma",
    "true_range",
]

# --- закрытый реестр набора (`TZ` §5.2) ------------------------------------------------

#: Ключи семейств индикаторов. Порядок — порядок перечисления в `TZ` §5.2; сам набор закрыт
#: контрактом и обязан совпасть с текстом ТЗ в обе стороны.
INDICATOR_FAMILIES: Final[tuple[str, ...]] = ("SMA", "EMA", "RSI", "MACD", "ATR", "BB")

#: Как каждое семейство написано в `TZ` §5.2 — дословно, включая уточнение метода у `RSI`
#: («RSI (Уайлдер)»). Уточнение держит `oscillators.py` (там ровно метод Уайлдера), а не имя:
#: второй реализации `RSI` в пакете быть не может, и контракт сверяет написание с текстом ТЗ.
FAMILY_TZ_SPELLINGS: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "SMA": "SMA",
        "EMA": "EMA",
        "RSI": "RSI (Уайлдер)",
        "MACD": "MACD",
        "ATR": "ATR",
        "BB": "Bollinger Bands",
    }
)

#: Привязка параметров окон из `TZ` §5.2 («окна индикаторов (`ema_fast`, `ema_slow`,
#: `rsi_period`, `macd`, `bb_period`, `bb_dev`, `atr_period`)») к семействам. Сверяется с ТЗ в
#: обе стороны: привязка «`bb_dev` к `ATR`» или параметр окна, которого в ТЗ нет, красят CI.
#:
#: Одно имя `macd` у ТЗ покрывает три окна метода (быстрое, медленное, сигнальное) — это
#: следствие формулировки ТЗ, а не наша экономия: `macd()` принимает `fast`, `slow` и
#: `signal_period` отдельно, и ни у одного окна значения по умолчанию нет.
WINDOW_PARAMS: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "ema_fast": "EMA",
        "ema_slow": "EMA",
        "rsi_period": "RSI",
        "macd": "MACD",
        "bb_period": "BB",
        "bb_dev": "BB",
        "atr_period": "ATR",
    }
)

#: Реализации каждого семейства. Контракт требует, чтобы у каждого названного ТЗ семейства была
#: хотя бы одна функция пакета, и чтобы каждая публичная функция индикаторов относилась к
#: названному семейству: «индикатор без требования» и «требование без индикатора» красят CI.
#: `macd` относится и к `EMA` (он построен из двух экспоненциальных сглаживаний), и к `MACD`.
FAMILY_IMPLEMENTATIONS: Final[MappingProxyType[str, tuple[str, ...]]] = MappingProxyType(
    {
        "SMA": ("sma",),
        "EMA": ("ema", "macd"),
        "RSI": ("rsi",),
        "MACD": ("macd",),
        "ATR": ("atr",),
        "BB": ("bollinger_bands",),
    }
)

#: Публичные функции-индикаторы — ровно математика, к которой привязаны окна ТЗ. Отдельно от
#: `__all__`: в `__all__` есть ещё типы и служебный отбор свечей.
INDICATOR_FUNCTIONS: Final[tuple[str, ...]] = (
    "sma",
    "ema",
    "macd",
    "rsi",
    "atr",
    "bollinger_bands",
)
