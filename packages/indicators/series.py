"""Входной слой индикаторов: свеча, отбор закрытых свечей и политика арифметики
(`REQ-strategy-ta-01`, `AC-market-data-03`, `ADR-056`, задача `T-401`, `TZ` §5.2 п. 1, `TZ` §11.2).

Модуль держит только то, что обязано быть общим у боя и бэктеста: один ответ на вопрос
«какие свечи участвуют в расчёте» и одно прочтение чисел.

Что закреплено этим модулем:

1. **В расчёт идут только закрытые свечи.** `REQ-strategy-ta-01`: «при расчёте используются
   только свечи с `ts + interval ≤ now_utc`», а `AC-market-data-03` требует, чтобы незакрытая
   свеча (`is_complete = false`) не попадала в индикаторы — и называет тест индикаторного слоя.
   Поэтому отбор живёт здесь, а не в стратегиях: `is_closed` и `closed_prefix` — единственная
   точка, и она принимает «сейчас» параметром, а не берёт из стенных часов (`TZ` §5: у стратегии
   нет времени «из стенных часов», время приходит в `StrategyContext.now_utc`).
2. **Арифметика — одна политика точности.** `INDICATOR_PRECISION` и режим округления объявлены
   один раз, деление и корень извлечения только через функции этого модуля (`divide`, `sqrt`),
   работающие в одном `decimal.Context`. Следствие: ряд из 60 баров и ряд из 600 баров дают
   одно и то же значение на общем баре, а не «свои» цифры из-за разного порядка операций.
3. **Значения индикаторов не нормализуются к шагу цены.** `min_price_increment` — свойство
   заявки (`REQ-order-executor-02`, нормализация цены при выставлении), а не свойства
   среднего: нормализованное среднее не совпадёт с расчётным, и сверка с серверными числами
   (`TZ` §5.2) потеряла бы смысл. Нормализацию делает вызывающий слой.
4. **У периодов и отклонения нет значений по умолчанию.** `REQ-strategy-engine-03`: неизвестный
   параметр — ошибка создания стратегии, а не «молча игнорируем»; значение окна задаёт
   конфигурация стратегии. Дефолт периода в слое породил бы второе число, независимое от
   `params`, и `R29 PARAMS_HASH_MISMATCH` терял бы опору.
5. **Разрыв истории — не ошибка слоя.** Окно индикатора считает **бары**, а не календарь:
   пропущенная свеча меняет набор баров, и это факт загрузки (`history_jobs`, `T-206`), а не
   дефект расчёта. Слой не изобретает политику разрывов (заполнение, гэпы, выходные) — она у
   `market-data`, и здесь она не дублируется.
6. **Цена обязана быть конечной, но может быть отрицательной.** `NaN`/`Inf` — дефект данных
   (он отравил бы все последующие значения), а отрицательная цена на срочном рынке и спредах
   законна, поэтому запрет на знак здесь не ставится (`TZ` §5.3: `price_type=POINT` для
   срочного рынка). `float` в слой не попадает: проверка типа на входе.
7. **Имя интервала здесь не переводится в длительность.** Реестр имён свечей (`TZ` §3.7:
   `5SEC … MONTH`) принадлежит `market-data`, а индикаторам нужна длительность; она приходит
   параметром `interval_length`. Дублировать реестр в двух пакетах — значит получить два
   числа, которые могут разойтись; контракт `tests/contract/test_indicators_contract.py` не
   даёт переводу имён появиться в этом пакете.
8. **Слой не заводит метрологии, журнала и сети.** Ни одного имени `§8.7`, ни одного ряда
   `§12.2`: индикатор — чистая функция (`CAPABILITY_MAP` №3: «чистые функции индикаторов без
   сети и БД»). Наблюдение за расхождением с серверными числами брокера — половина той же
   задачи `T-401`, и она заведена позицией §4: образа ответов брокера в репозитории нет.

Чего здесь сознательно нет (границы среза, а не недоделка): сверки с расчётным эндпоинтом
брокера (`ADR-056` п. 11: нет клиента `ADR-054` и нет образа ответа), свечных
отношений БД (`T-204`, ревизия не заводилась), реестра интервалов и загрузки истории
(`T-206`).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import ROUND_HALF_EVEN, Context, Decimal
from typing import Final

# --- политика точности ---------------------------------------------------------------

#: Значимых разрядов в результатах индикаторов. Число взято как «разрядность `Decimal`
#: по умолчанию», а не как «точность цены»: `numeric(20,8)` таблицы `candles` — 28 разрядов,
#: поэтому потолок совпадает и с типом источника, и со стоимостью операций. Правка числа
#: обязана сопровождаться правкой `ADR-056`: она меняет цифры кросс-чека `TZ` §5.2.
INDICATOR_PRECISION: Final = 28

#: Режим округления один на весь слой. `ROUND_HALF_EVEN` выбран вместо `ROUND_HALF_UP`,
#: потому что индикаторные значения складываются и входят в полосы: симметричное округление
#: не смещает среднее вверх на длинных рядах.
INDICATOR_ROUNDING: Final = ROUND_HALF_EVEN

#: Единый контекст арифметики. Деление и корень извлекаются **только** через него
#: (контракт запрещает оператор `/` в модулях индикаторов), иначе одно и то же значение
#: расходилось бы при разном порядке операций.
CALC: Final[Context] = Context(prec=INDICATOR_PRECISION, rounding=INDICATOR_ROUNDING)

#: Результат индикатора, выровненный по входному ряду: позиция `None` означает «на этом баре
#: значения ещё нет» (разогрев окна). Второй смысл у `None` запрещён: «свечи нет» — это длина
#: ряда, а не его значение, и смешение этих двух случаев лишило бы стратегию возможности
#: отличить «данных мало» от «данных нет вовсе».
type Series = tuple[Decimal | None, ...]

# --- ошибки --------------------------------------------------------------------------


class IndicatorError(ValueError):
    """Общий предок отказов индикаторного слоя: вызывающий слой ловит его одним `except`."""


class IndicatorInputError(IndicatorError):
    """Дефект входных данных: пустой ряд, `NaN` в цене, наивное время, кривая свеча.

    Это не «рынок такой»: такой ряд нельзя ни посчитать, ни объяснить оператору, поэтому
    отказ происходит до вычислений, а не в виде странного значения.
    """


class IndicatorParameterError(IndicatorError):
    """Отказ параметра окна: период меньше единицы, отрицательное отклонение, порядок окон.

    Числа приходят из `params` стратегии (`REQ-strategy-engine-03`), поэтому отказ обязан
    называть параметр и требуемое условие — по нему страница создания стратегии отвечает
    человеку, а не «внутренняя ошибка».
    """


# --- арифметика через общий контекст --------------------------------------------------


def add(first: Decimal, second: Decimal) -> Decimal:
    """Сложение в общем контексте."""
    return CALC.add(first, second)


def subtract(minuend: Decimal, subtrahend: Decimal) -> Decimal:
    """Вычитание в общем контексте."""
    return CALC.subtract(minuend, subtrahend)


def multiply(first: Decimal, second: Decimal) -> Decimal:
    """Умножение в общем контексте."""
    return CALC.multiply(first, second)


def divide(numerator: Decimal, denominator: Decimal) -> Decimal:
    """Деление в общем контексте.

    Ноль в знаменателе — ловушка контекста (`DivisionByZero`): в слое нет места, где знаменатель
    мог бы обратиться в ноль ненамеренно, а «тихий» результат вроде бесконечности отравил бы
    все последующие значения ряда.
    """
    return CALC.divide(numerator, denominator)


def square_root(value: Decimal) -> Decimal:
    """Корень в общем контексте (полосы Боллинджера)."""
    return CALC.sqrt(value)


def mean(values: Sequence[Decimal], count: int) -> Decimal:
    """Среднее арифметическое в общем контексте."""
    return divide(sum(values, Decimal(0)), Decimal(count))


# --- свеча ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Candle:
    """Свеча в форме таблицы `candles` (`TZ` §4.4): `ts` — **начало** свечи, UTC.

    Поля повторяют колонки источника (`uid` намеренно опущен: индикатор не выбирает
    инструмент, это делает вызывающий слой), поэтому слой не изобретает свою доменную модель
    истории. `is_complete = false` — свеча не закрыта источником подтверждения (`§4.4
    REQ-market-data-03`), и в расчёт она не идёт.
    """

    interval: str
    ts: datetime
    open: Decimal
    high: Decimal
    low: Decimal
    close: Decimal
    volume: int
    is_complete: bool

    def __post_init__(self) -> None:
        if self.ts.tzinfo is None or self.ts.tzinfo.utcoffset(self.ts) is None:
            raise IndicatorInputError(
                f"свеча {self.ts}: наивное время недопустимо (TZ §2.7): время свечи — UTC с tzinfo"
            )
        if not self.interval:
            raise IndicatorInputError("свеча: пустое имя интервала — ряд нельзя соотнести с окном")
        for name, value in (
            ("open", self.open),
            ("high", self.high),
            ("low", self.low),
            ("close", self.close),
        ):
            require_decimal(value, where=f"свеча {self.ts}: цена {name}")
        if self.high < self.low:
            raise IndicatorInputError(
                f"свеча {self.ts}: high {self.high} ниже low {self.low} — набор цен противоречив"
            )
        body_high = max(self.open, self.close)
        body_low = min(self.open, self.close)
        if self.high < body_high or self.low > body_low:
            raise IndicatorInputError(
                f"свеча {self.ts}: high/low не накрывают тело свечи "
                f"(high={self.high}, low={self.low}, тело {body_low}…{body_high})"
            )
        if isinstance(self.volume, bool) or not isinstance(self.volume, int):
            raise IndicatorInputError(
                f"свеча {self.ts}: объём обязан быть целым (TZ §4.4: bigint), получено "
                f"{type(self.volume).__name__}"
            )
        if self.volume < 0:
            raise IndicatorInputError(f"свеча {self.ts}: отрицательный объём {self.volume}")


def is_closed(candle: Candle, *, interval_length: timedelta, now_utc: datetime) -> bool:
    """Закрыта ли свеча на момент `now_utc` — ровно правило `REQ-strategy-ta-01`.

    `ts + interval_length ≤ now_utc`: свеча закрыта в конце своего интервала, и до этого момента
    её `close` не существует как факт рынка. Отдельная функция нужна потому, что бэктест (`§11.2`)
    и боевой цикл обязаны отвечать на вопрос одинаково: одна формулировка — один ответ.
    """
    if not candle.is_complete:
        return False
    return add_moments(candle.ts, interval_length) <= now_utc


def closed_prefix(
    candles: Sequence[Candle], *, interval_length: timedelta, now_utc: datetime
) -> tuple[Candle, ...]:
    """Закрытые на `now_utc` свечи упорядоченного ряда истории.

    Три фактора проверок:

    * порядок по `ts` строгий: дубль свечи — дефект загрузки (первичный ключ `candles` — `(uid,
      interval, ts)`, `§4.4`), а молча проигнорированный дубль удваивает бар в окне;
    * смешанные интервалы в одном ряду — дефект вызова: окно «20 баров» у рядов разного
      интервала означает разное время, поэтому имена сверяются между свечами;
    * незакрытая свеча и свеча, у которой `ts + interval_length > now_utc`, снимаются;
      остальные сохраняются в исходном порядке.

    Длительность `interval_length` обязан передавать вызывающий слой для того же интервала,
    что указан в свечах: перевод имени интервала в длительность — зона `market-data` (`§3.7`),
    а не этого пакета.
    """
    if interval_length <= timedelta(0):
        raise IndicatorParameterError(
            f"длительность интервала обязана быть положительной, получено {interval_length}"
        )
    if not _is_aware(now_utc):
        raise IndicatorInputError("now_utc обязан быть осознанным (TZ §2.7): наивное время")
    require_candle_order(candles)
    return tuple(
        candle
        for candle in candles
        if is_closed(candle, interval_length=interval_length, now_utc=now_utc)
    )


def require_candle_order(candles: Sequence[Candle]) -> None:
    """Проверить, что ряд свечей упорядочен по `ts` строго и все свечи одного интервала.

    Нужен и отбору (`closed_prefix`), и `ATR`: последний сравнивает свечу с закрытием
    предыдущей, поэтому переставленный бар менял бы числа, а не только порядок вывода.
    Дублирование проверки в двух местах дороже, чем один общий проход: расхождение двух
    представлений о порядке не поймать ничем, кроме случайного случая.
    """
    interval_name: str | None = None
    previous_ts: datetime | None = None
    for candle in candles:
        if not isinstance(candle, Candle):
            raise IndicatorInputError(
                f"элемент ряда обязан быть Candle, получено {type(candle).__name__}: "
                f"ряд свечей нельзя собрать из цен закрытия — high/low участвуют в расчёте"
            )
        if interval_name is None:
            interval_name = candle.interval
        elif candle.interval != interval_name:
            raise IndicatorInputError(
                f"в одном ряду смешаны интервалы {interval_name!r} и {candle.interval!r}: "
                f"окно «N баров» у рядов разного интервала означает разное время"
            )
        if previous_ts is not None and candle.ts <= previous_ts:
            raise IndicatorInputError(
                f"свеча {candle.ts} не позже предыдущей {previous_ts}: ряд истории не упорядочен"
            )
        previous_ts = candle.ts


def closed_closes(
    candles: Sequence[Candle], *, interval_length: timedelta, now_utc: datetime
) -> tuple[Decimal, ...]:
    """Цены закрытия **только закрытых** свечей: отбор и мост к рядам в одном вызове.

    Это рекомендованная точка входа для расчётов: `closed_prefix` + `closes_of` по отдельности
    вызывающий слой склеивает руками, и ошибка склейки (забыть отбор) выглядела бы как
    обычное значение индикатора, а не как отказ. `AC-market-data-03` («незакрытая свеча не
    попадает в индикаторы») и `REQ-strategy-ta-01` («только свечи с `ts + interval ≤ now_utc`»)
    потому и держатся одной функцией: второй путь к ценам закрытия здесь — `closes_of` от уже
    отобранного ряда, и он тот же самый.

    Порядок и имена интервалов проверяются внутри `closed_prefix`, поэтому пустой ответ после
    отбора — это «закрытых свечей нет», а не «ряда не было» (`first_defined_index` различает
    «данных мало» и «данных нет вовсе» на уровне индикатора).
    """
    return closes_of(closed_prefix(candles, interval_length=interval_length, now_utc=now_utc))


def closes_of(candles: Sequence[Candle]) -> tuple[Decimal, ...]:
    """Цены закрытия ряда в том же порядке.

    Единственный мост от свечей к рядам закрытия: второй способ собрать `close` в пакете
    появился бы как второй путь незакрытой свечи в расчёт, и `AC-market-data-03` перестал бы
    держаться.
    """
    return tuple(candle.close for candle in candles)


def first_defined_index(values: Series) -> int | None:
    """Индекс первого определённого значения ряда (`None` — разогрев ещё не закончился).

    Нужен вызывающему слою, чтобы различить «данных мало» и «данных нет вовсе»: молча взять
    последнее значение из ряда одних `None` — значит посигналить на пустоте.
    """
    for index, value in enumerate(values):
        if value is not None:
            return index
    return None


def defined_values(row: Sequence[Decimal | None]) -> tuple[Decimal, ...]:
    """Значения ряда без позиций разогрева (`None`).

    Нужен не только `MACD`: сигнальная линия сглаживает только определённую часть разности,
    а нули разогрева вошли бы в неё как настоящие значения разности. Вызывающий слой так же
    не обязан «дополнять» незагретый хвост нулём или первым значением — второй носитель этой
    подмены в пакете запрещён.
    """
    return tuple(value for value in row if value is not None)


# --- проверки входа -------------------------------------------------------------------


def require_positive_period(period: int, *, name: str) -> int:
    """Период окна — целое не меньше единицы.

    Тип проверяется явно: `params` стратегии приходят из JSON, и `14.0` (число с точкой в JSON)
    дошло бы до нарезки ряда и дало `TypeError` в арифметике вместо отказа, называющего
    параметр. `bool` отсекается отдельно: `True` — арифметически единица, но параметр окна со
    значением `true` означает опечатку конфигурации, а не окно длины 1.
    """
    if isinstance(period, bool) or not isinstance(period, int) or period < 1:
        raise IndicatorParameterError(f"параметр {name} обязан быть целым ≥ 1, получено {period!r}")
    return period


def require_macd_order(*, fast: int, slow: int, signal_period: int) -> None:
    """Проверить тройку окон `MACD`: `fast < slow`, `signal_period ≥ 1`.

    Порядок окон проверяется явно, потому что перевёрнутая пара (`ema_fast` = 26,
    `ema_slow` = 12) не даёт ни ошибки арифметики, ни признака в значениях — только линию
    с обратным знаком, по которой стратегия входила бы наоборот.
    """
    require_positive_period(fast, name="ema_fast")
    require_positive_period(slow, name="ema_slow")
    require_positive_period(signal_period, name="macd.signal")
    if fast >= slow:
        raise IndicatorParameterError(
            f"окна MACD обязаны идти в порядке fast < slow, получено fast={fast}, slow={slow}"
        )


def require_closes(values: Sequence[Decimal], *, period: int, name: str) -> tuple[Decimal, ...]:
    """Проверить ряд цен закрытия и вернуть его неизменным.

    Пустой ряд — отказ, а не пустой результат: «ряд пустой» и «ряд слишком короткий для окна»
    различаются для оператора (первый — нет данных вовсе). `NaN` в любой позиции отравляет и
    окно, и все последующие значения, поэтому проверяется весь ряд, а не только его хвост.
    """
    require_positive_period(period, name=name)
    if not values:
        raise IndicatorInputError("пустой ряд цен закрытия: считать нечего")
    closes = tuple(values)
    for index, value in enumerate(closes):
        require_decimal(value, where=f"цена закрытия в позиции {index}")
    return closes


def require_candles(candles: Sequence[Candle], *, period: int, name: str) -> tuple[Candle, ...]:
    """Проверить свечной ряд (для `ATR`) и вернуть его неизменным.

    Порядок баров проверяется здесь, а не только в `closed_prefix`: `ATR` читает `close`
    предыдущей свечи, и ряд, собранный из двух выборок разной сортировки, дал бы тихую
    подмену значений.
    """
    require_positive_period(period, name=name)
    if not candles:
        raise IndicatorInputError("пустой ряд свечей: считать нечего")
    series = tuple(candles)
    require_candle_order(series)
    return series


def require_deviation(deviation: Decimal, *, name: str) -> Decimal:
    """Отклонение полос — `Decimal` и не отрицательное.

    Тип проверяется явно, а не через аннотацию: `params` стратегии приходят из JSON, и `float`
    из конфигурации попал бы в расчёт цен (`TZ` §15: `float` для денег запрещён). Отрицательное
    отклонение переставило бы верхнюю и нижнюю полосу местами, и сигнал «ниже нижней полосы»
    стал бы сигналом «выше верхней».
    """
    if not isinstance(deviation, Decimal):
        raise IndicatorParameterError(
            f"параметр {name} обязан быть Decimal, получено {type(deviation).__name__}"
        )
    if not deviation.is_finite():
        raise IndicatorParameterError(f"параметр {name} не конечен ({deviation})")
    if deviation < 0:
        raise IndicatorParameterError(f"параметр {name} обязан быть ≥ 0, получено {deviation}")
    return deviation


# --- служебное ------------------------------------------------------------------------


def require_decimal(value: object, *, where: str) -> Decimal:
    """Проверить, что значение — конечное `Decimal`, и вернуть его без изменений.

    Проверка типа явная, а не через аннотацию: `params` стратегии приходят из JSON, а `float`
    из конфигурации попал бы в расчёт цены (`TZ` §15: `float` для денег запрещён) и дал бы не
    отказ, а тихую потерю разрядов. `bool` отсекается вместе с не-числами: арифметически это
    0/1, но как цена или отклонение это опечатка конфигурации.
    """
    if isinstance(value, bool) or not isinstance(value, Decimal):
        raise IndicatorInputError(f"{where}: ожидается Decimal, получено {type(value).__name__}")
    if not value.is_finite():
        raise IndicatorInputError(f"{where} не конечна ({value})")
    return value


def _is_aware(moment: datetime) -> bool:
    """Осознанное ли время (своя проверка: пакет не тянет в слой ничего, кроме стандартной
    библиотеки, и `packages.common.clock` здесь не исключение — контракт чистоты слоя)."""
    return moment.tzinfo is not None and moment.tzinfo.utcoffset(moment) is not None


def add_moments(moment: datetime, length: timedelta) -> datetime:
    """Сложить момент и длительность — одна точка, где время встречается с окном."""
    return moment + length
