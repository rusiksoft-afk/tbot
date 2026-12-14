"""Общие классы отказов, два класса ошибок и проверки значений (`ADR-100`, `T-203` `R1`).

Модуль держит то, что в слое повторялось бы несколько раз: два класса отказа, закрытые слова
«ряд испорчен» и «вызов неверен», и проверки значений. Повторение этих проверок в каждом
модуле пакета означало бы, что у одного и того же дефекта рядов появляются разные слова.

Два класса отказа различаются намеренно и это не косметика:

- `CatalogDataError` — **ряд источника** испорчен (пустая строка, наивный момент, перевёрнутое
  окно, флаг не флаг, счёт не положительный). Слово ряда входит в закрытый перечень
  `CATALOG_ROW_REFUSALS`: источник (будущий клиент брокера) прислал то, что нельзя разобрать.
- `CatalogSetupError` — **вызов слою** неверен (запрошен день вне названного диапазона, имя
  измеримого признака вне реестра, род заявки вне перечня). Ошибка вызова не должна выглядеть
  как «источник не прислал данных»: иначе дыра в коде слоя читается как отсутствие данных
  брокера.

Ни вердиктов, ни слов отказа здесь нет у двух названных причин: вердикты отвечают на вопрос
задачи («готовы ли данные», «разрешён ли инструмент»), а отвечают модули `card.py`,
`admission.py`, `trading_status.py` и `schedule.py`.

Чего здесь сознательно нет: своего источника времени (момент всегда приходит параметром —
приём `ADR-056` п. 3), базы, метрологии, журнала, сети, библиотеки брокера (`ADR-054`).
"""

from __future__ import annotations

from datetime import UTC, date, datetime
from decimal import Decimal
from typing import Final

# --- числа -----------------------------------------------------------------------------------

#: Пол длины служебного поля (имя признака, значение признака допустимого). Число — границы
#: носителя, а не ТЗ: в `docs/tz` потолка длины для тикера/класс-кода нет, поэтому оно
#: названо в `ADR-100` и держится гейтом (приём `ADR-099` п. 6 для `NAME_MAX_CHARS`).
TEXT_MAX_CHARS: Final = 256

# --- слова отказов ---------------------------------------------------------------------------

#: Ряд источника пуст в обязательной строке.
CATALOG_ROW_TEXT_BLANK: Final = "CATALOG_ROW_TEXT_BLANK"
#: Момент ряда без часового пояса (`docs/tz/02 §2.7`: наивное время в системе не живёт).
CATALOG_ROW_MOMENT_NOT_AWARE: Final = "CATALOG_ROW_MOMENT_NOT_AWARE"
#: Окно ряда перевёрнуто: конец раньше начала.
CATALOG_ROW_MOMENT_REVERSED: Final = "CATALOG_ROW_MOMENT_REVERSED"
#: Окно ряда задано половинкой пары: начало есть, конца нет (или наоборот).
CATALOG_ROW_WINDOW_HALF_PAIR: Final = "CATALOG_ROW_WINDOW_HALF_PAIR"
#: Счёт (лотность) не положительное целое — `docs/tz/04 §4.3` держит это же отношением
#: (`lot int not null check (lot>0)`), и слой обязан отсечь дефект до обращения к базе.
CATALOG_ROW_COUNT_NOT_POSITIVE: Final = "CATALOG_ROW_COUNT_NOT_POSITIVE"
#: Цена/шаг не положительный `Decimal` — второй `CHECK` той же строки `§4.3`.
CATALOG_ROW_AMOUNT_NOT_POSITIVE: Final = "CATALOG_ROW_AMOUNT_NOT_POSITIVE"
#: Флаг ряда не boolean: `true`/`1`/`"true"` из источника не превращаются в флаг молча.
CATALOG_ROW_FLAG_NOT_BOOL: Final = "CATALOG_ROW_FLAG_NOT_BOOL"
#: Ряд называет значение вне закрытого домена (род инструмента, статус, измеримый признак).
CATALOG_ROW_VALUE_UNKNOWN: Final = "CATALOG_ROW_VALUE_UNKNOWN"
#: Ряд относится не к запрошенному ключу: обмен/день не совпали с запросом.
CATALOG_ROW_KEY_MISMATCH: Final = "CATALOG_ROW_KEY_MISMATCH"
#: В колонке дня лежит не дата (`date`) или лежит `datetime`: день — это не момент
#: (`docs/tz/03 §3.3` называет параметр `interval` «день» отдельно от `from`/`to`).
CATALOG_ROW_DAY_NOT_DATE: Final = "CATALOG_ROW_DAY_NOT_DATE"
#: Торговый день без окна: `is_trading_day = true`, а `start_ts`/`end_ts` нет.
CATALOG_SCHEDULE_WINDOW_MISSING: Final = "CATALOG_SCHEDULE_WINDOW_MISSING"
#: Окно при неторговом дне: `is_trading_day = false`, а окно ряда задано.
CATALOG_SCHEDULE_WINDOW_ON_NON_TRADING_DAY: Final = "CATALOG_SCHEDULE_WINDOW_ON_NON_TRADING_DAY"
#: Окно сессии выходит за полное окно дня (`start_ts`/`end_ts` `docs/tz/04 §4.3`).
CATALOG_SCHEDULE_WINDOW_OUTSIDE_SESSION: Final = "CATALOG_SCHEDULE_WINDOW_OUTSIDE_SESSION"
#: Основная и вечерняя сессии пересекаются: одна секунда не может принадлежать двум сессиям.
CATALOG_SCHEDULE_SESSIONS_OVERLAP: Final = "CATALOG_SCHEDULE_SESSIONS_OVERLAP"

#: День запроса вне названного диапазона: «не спросили» неотлично от «не торговый день».
CATALOG_ARG_DAY_OUT_OF_RANGE: Final = "CATALOG_ARG_DAY_OUT_OF_RANGE"
#: Моменты вызова перевёрнуты: замер позже момента запроса.
CATALOG_ARG_MOMENT_REVERSED: Final = "CATALOG_ARG_MOMENT_REVERSED"
#: Диапазон дней перевёрнут.
CATALOG_ARG_DAY_RANGE_REVERSED: Final = "CATALOG_ARG_DAY_RANGE_REVERSED"
#: В аргументе дня лежит `datetime` или не дата: день запроса — это не момент (`§4.3` `day date`).
CATALOG_ARG_DAY_NOT_DATE: Final = "CATALOG_ARG_DAY_NOT_DATE"
#: Род заявки вне закрытого перечня (`docs/tz/03 §3.4` называет два флага доступности).
CATALOG_ARG_ORDER_KIND_UNKNOWN: Final = "CATALOG_ARG_ORDER_KIND_UNKNOWN"
#: Измеримый признак whitelist вне перечня `docs/tz/01 §1.4`.
CATALOG_ARG_DIMENSION_UNKNOWN: Final = "CATALOG_ARG_DIMENSION_UNKNOWN"
#: Род сигнала «обновить по событию» вне перечня `docs/tz/03 §3.5`.
CATALOG_ARG_SIGNAL_UNKNOWN: Final = "CATALOG_ARG_SIGNAL_UNKNOWN"
#: Имя поля карточки вне реестра поля→роль.
CATALOG_ARG_FIELD_UNKNOWN: Final = "CATALOG_ARG_FIELD_UNKNOWN"
#: Момент, переданный слою, без часового пояса.
CATALOG_ARG_MOMENT_NOT_AWARE: Final = "CATALOG_ARG_MOMENT_NOT_AWARE"
#: Строка вызова пуста там, где обязана называть ключ (обмен, идентификатор инструмента).
CATALOG_ARG_TEXT_BLANK: Final = "CATALOG_ARG_TEXT_BLANK"
#: Набор значений признака пуст: такое разрешение не совпало бы ни с одним инструментом.
CATALOG_ARG_VALUES_EMPTY: Final = "CATALOG_ARG_VALUES_EMPTY"
#: Флаг аргумента вызова не boolean (список разрешений администратора).
CATALOG_ARG_FLAG_NOT_BOOL: Final = "CATALOG_ARG_FLAG_NOT_BOOL"

#: Закрытый перечень слов «ряд источника испорчен».
CATALOG_ROW_REFUSALS: Final[tuple[str, ...]] = (
    CATALOG_ROW_TEXT_BLANK,
    CATALOG_ROW_MOMENT_NOT_AWARE,
    CATALOG_ROW_MOMENT_REVERSED,
    CATALOG_ROW_WINDOW_HALF_PAIR,
    CATALOG_ROW_COUNT_NOT_POSITIVE,
    CATALOG_ROW_AMOUNT_NOT_POSITIVE,
    CATALOG_ROW_FLAG_NOT_BOOL,
    CATALOG_ROW_VALUE_UNKNOWN,
    CATALOG_ROW_KEY_MISMATCH,
    CATALOG_ROW_DAY_NOT_DATE,
    CATALOG_SCHEDULE_WINDOW_MISSING,
    CATALOG_SCHEDULE_WINDOW_ON_NON_TRADING_DAY,
    CATALOG_SCHEDULE_WINDOW_OUTSIDE_SESSION,
    CATALOG_SCHEDULE_SESSIONS_OVERLAP,
)

#: Закрытый перечень слов «вызов слою неверен».
CATALOG_ARG_REFUSALS: Final[tuple[str, ...]] = (
    CATALOG_ARG_DAY_OUT_OF_RANGE,
    CATALOG_ARG_DAY_RANGE_REVERSED,
    CATALOG_ARG_DAY_NOT_DATE,
    CATALOG_ARG_MOMENT_REVERSED,
    CATALOG_ARG_ORDER_KIND_UNKNOWN,
    CATALOG_ARG_DIMENSION_UNKNOWN,
    CATALOG_ARG_SIGNAL_UNKNOWN,
    CATALOG_ARG_FIELD_UNKNOWN,
    CATALOG_ARG_MOMENT_NOT_AWARE,
    CATALOG_ARG_TEXT_BLANK,
    CATALOG_ARG_VALUES_EMPTY,
    CATALOG_ARG_FLAG_NOT_BOOL,
)

CATALOG_ALL_REFUSALS: Final[tuple[str, ...]] = CATALOG_ROW_REFUSALS + CATALOG_ARG_REFUSALS

# --- классы отказов --------------------------------------------------------------------------


class CatalogError(ValueError):
    """Общий предок: у отказа слоя есть слово из закрытого перечня и названо место."""


class CatalogDataError(CatalogError):
    """Ряд источника разобрать нельзя — ответ брокера (или будущего носителя) испорчен."""


class CatalogSetupError(CatalogError):
    """Вызов слою собран неверно: код вызывающего слоя, а не данные источника."""


# --- проверки -------------------------------------------------------------------------------


def require_text(value: object, *, where: str, word: str) -> str:
    """Непустая строка разумной длины; пустая строка — отказ, а не «значения нет»."""
    if not isinstance(value, str):
        raise CatalogDataError(f"{where}: {CATALOG_ROW_TEXT_BLANK} ({type(value).__name__})")
    if not value.strip():
        raise CatalogDataError(f"{where}: {word} (пустая строка)")
    if len(value) > TEXT_MAX_CHARS:
        raise CatalogDataError(f"{where}: {CATALOG_ROW_TEXT_BLANK} длиннее {TEXT_MAX_CHARS} знаков")
    return value.strip()


def require_argument_text(value: object, *, where: str) -> str:
    """То же для аргумента вызова: пустой аргумент называется словом вызова."""
    if not isinstance(value, str) or not value.strip():
        raise CatalogSetupError(f"{where}: {CATALOG_ARG_TEXT_BLANK}")
    if len(value) > TEXT_MAX_CHARS:
        raise CatalogSetupError(
            f"{where}: {CATALOG_ARG_TEXT_BLANK} длиннее {TEXT_MAX_CHARS} знаков"
        )
    return value.strip()


def require_moment(value: object, *, where: str, word: str) -> datetime:
    """Осознанный момент: наивный `datetime` в системе не живёт (`docs/tz/02 §2.7`)."""
    if not isinstance(value, datetime):
        raise CatalogDataError(f"{where}: {word} ({type(value).__name__})")
    if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
        raise CatalogDataError(f"{where}: {word}")
    return value


def require_argument_moment(value: object, *, where: str) -> datetime:
    """Момент аргумента (`now`): отказ называется словом вызова, а не словом ряда."""
    if not isinstance(value, datetime):
        raise CatalogSetupError(f"{where}: {CATALOG_ARG_MOMENT_NOT_AWARE}")
    if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
        raise CatalogSetupError(f"{where}: {CATALOG_ARG_MOMENT_NOT_AWARE}")
    return value


def require_optional_moment(value: object, *, where: str) -> datetime | None:
    """Опциональный момент ряда: `None` законно, наивное значение — отказ."""
    if value is None:
        return None
    return require_moment(value, where=where, word=CATALOG_ROW_MOMENT_NOT_AWARE)


def require_pair(start: object, end: object, *, where: str) -> tuple[datetime, datetime] | None:
    """Пара окна: либо оба момента, либо ничего; перевёрнутое окно — отказ."""
    if (start is None) != (end is None):
        raise CatalogDataError(f"{where}: {CATALOG_ROW_WINDOW_HALF_PAIR}")
    if start is None or end is None:
        return None
    first = require_moment(start, where=f"{where} начало", word=CATALOG_ROW_MOMENT_NOT_AWARE)
    second = require_moment(end, where=f"{where} конец", word=CATALOG_ROW_MOMENT_NOT_AWARE)
    if second < first:
        raise CatalogDataError(f"{where}: {CATALOG_ROW_MOMENT_REVERSED}")
    return first, second


def require_row_day(value: object, *, where: str) -> date:
    """День **ряда**: обязана быть датой. `datetime` в колонке дня — испорченный ряд, а не
    отказ вызова: `docs/tz/04 §4.3` держит колонку `day date`, а момент — другая колонка.
    """
    if isinstance(value, datetime) or not isinstance(value, date):
        raise CatalogDataError(f"{where}: {CATALOG_ROW_DAY_NOT_DATE} ({type(value).__name__})")
    return value


def require_day(value: object, *, where: str) -> date:
    """Календарный день **аргумента** (`§4.3` `day date`): `datetime` днём не считается.

    Слово здесь своё, а не `CATALOG_ROW_DAY_NOT_DATE`: день просит вызывающий слой (`§12.5`
    называет день расписания), и находка обязана относиться к коду слоя, а не к ряду источника.
    """
    if isinstance(value, datetime) or not isinstance(value, date):
        raise CatalogSetupError(f"{where}: {CATALOG_ARG_DAY_NOT_DATE} ({type(value).__name__})")
    return value


def require_argument_flag(value: object, *, where: str) -> bool:
    """Флаг из аргументов вызова (список разрешений администратора), а не из ряда источника.

    Отказ называет фактический тип: `1` и `True` — разные значения, и режим «не boolean»
    относится здесь к вызывающему слою, а не к ряду брокера (`ADR-100` п. 4).
    """
    if not isinstance(value, bool):
        raise CatalogSetupError(f"{where}: {CATALOG_ARG_FLAG_NOT_BOOL} ({type(value).__name__})")
    return value


def require_flag(value: object, *, where: str) -> bool:
    """Флаг ряда: только `bool`. `int`/`str` приведением не становятся."""
    if not isinstance(value, bool):
        raise CatalogDataError(f"{where}: {CATALOG_ROW_FLAG_NOT_BOOL} ({type(value).__name__})")
    return value


def require_positive_count(value: object, *, where: str) -> int:
    """Положительное целое (`§4.3`: `check (lot>0)`)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise CatalogDataError(
            f"{where}: {CATALOG_ROW_COUNT_NOT_POSITIVE} ({type(value).__name__})"
        )
    if value <= 0:
        raise CatalogDataError(f"{where}: {CATALOG_ROW_COUNT_NOT_POSITIVE} ({value})")
    return value


def require_positive_amount(value: object, *, where: str) -> Decimal:
    """Положительный `Decimal` (`§4.3`: `numeric(20,8) not null check (>0)`)."""
    if not isinstance(value, Decimal):
        raise CatalogDataError(
            f"{where}: {CATALOG_ROW_AMOUNT_NOT_POSITIVE} ({type(value).__name__})"
        )
    if value <= 0:
        raise CatalogDataError(f"{where}: {CATALOG_ROW_AMOUNT_NOT_POSITIVE} ({value})")
    return value


def require_optional_amount(value: object, *, where: str) -> Decimal | None:
    """Опциональная цена ряда: `None` законно, `float` — отказ (`ADR-056` п. 5)."""
    if value is None:
        return None
    return require_positive_amount(value, where=where)


def require_known(value: object, *, allowed: tuple[str, ...], where: str, word: str) -> str:
    """Значение из закрытого домена: чужое значение — отказ, а не «неизвестное»."""
    text = require_text(value, where=where, word=CATALOG_ROW_TEXT_BLANK)
    if text not in allowed:
        raise CatalogDataError(f"{where}: {word} ({text})")
    return text


def utc_day(value: datetime) -> date:
    """День момента в UTC: сравнение дней идёт в одном поясе, иначе окно съедет."""
    return value.astimezone(UTC).date()
