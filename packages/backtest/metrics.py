"""Метрики бэктеста: обязательный набор `TZ` §11.2 — одна формула на метрику, единица и версия.

Модуль заводит `REQ-backtest-02` (задача `T-504`, срез `R1`, оформление — `ADR-060`): каждая метрика
раздела «Метрики (обязательный набор)» считается **одной** формулой, живущей в этом модуле, и
отдаётся вместе с единицей и версией формулы — той строкой ТЗ, которая требует хранить метрики
«с единицей и версией формулы». Вырожденные случаи (0 сделок, 1 сделка, все убыточные) не подменяются
нулями: метрика отсутствует с названной причиной из закрытого перечня `METRIC_ABSENT_REASONS`.

Три границы этого среза, и все три — границы, а не недоделка:

1. **Метрики читают след прогона, а не ведут свои накопители.** Ряд эквити строится из строк
   `PhaseRecord` фазы «обновление позиции/кэша» — тех же строк, которыми проверяется порядок фаз
   (`ADR-057` п. 2): `cash_after` и `position_after` берутся **после** фазы, а цена закрытия — из ряда
   датасета, на котором прогон исполнялся. Сделочные метрики считаются по `AppliedFill` и
   `AppliedForcedExit`, плановая цена — по `BarDecisions` и очереди `PendingOrder`. Второй книги
   позиции и второго журнала кэша здесь нет, а несогласованность следа и исполнений — отказ до
   первого расчёта (`_require_cash_identity`). Сторона принудительного закрытия выводится из позиции
   **на момент** закрытия — пары «позиция, внесённая в бар» и «дельта исполнений этого бара»
   (`ADR-063` п. 2): строка фазы исполнения показывает состояние до баровых исполнений, а позицию
   меняет следующая фаза. Накопителя по ряду при этом нет: чтение — одна свеча.
2. **Носителя хранения нет.** Строка `§11.2` требует сохранять каждую метрику в
   таблицу-носитель прогона; этим срезом она не исполняется и не изображается:
   таблиц прогонов и их метрик в схеме нет, имя таблицы из ТЗ в коде не заведено,
   слоты Alembic `0009`/`0010` забронированы `ADR-051` и не занимались (голова
   `0008`). Обращений к базе в модуле нет: `MetricValue` — значение, которое
   сохранит вызывающий слой, когда носитель появится.
3. **Правил модели исполнения здесь нет.** Метрики описывают уже исполненное: проскальзывание, доля
   объёма бара и тариф живут в `fill_model.py` (`ADR-059` п. 1), и в этом модуле их нет —
   `slippage_vs_plan_bps` сравнивает цену исполнения с **планом заявки**, а не пересчитывает правило.
   Делитель базисных пунктов импортируется у модели (`BASIS_POINTS`): второй копии числа нет.

Чего здесь сознательно нет: датасетов и манифеста (`T-501`), оптимизатора, walk-forward и
стресс-периодов `§11.3` (`T-505`), карточки прогона и кодов предупреждений `§11.4` (`T-506`), отчёта
«paper vs backtest» (`T-507`), конфигурации стратегии и носителя `params` (`T-402`), шкалы риска
(`§6`, `T-403`). Обязательный «стресс-срез» `slippage_bps ±5` считается по **двум готовым прогонам**
(`stress_slice`): пересобирать модель и заново гонять движок этот модуль не вправе — значения
тарифа и проскальзывания принадлежат модели и вызывающему слою, а расхождение с реестром метрик
метрикам Prometheus (`ADR-039`, `TZ` §12.2) названо позицией: метрики бэктеста — не
ряды выгрузки `/metrics`, а значения прогона, и реестр `§12.2` не расширяется
(позиция — `ADR-060` п. 8; правку ТЗ агент не делал).

Арифметика: только `Decimal` (`TZ` §15: `float` для денег запрещён) в одном контексте
`METRIC_CONTEXT` — нелинейные операции (`sqrt` для отклонений, `power` для годовой ставки) идут
только через него. Своего источника времени у модуля нет (`§13.3` п. 8): моменты приходят из следа
прогона и ряда свечей, поэтому два прогона на одном ряду дают те же числа.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from decimal import ROUND_HALF_EVEN, Context, Decimal, InvalidOperation, Overflow
from types import MappingProxyType
from typing import Final

from packages.backtest.engine import AppliedForcedExit, BacktestRun
from packages.backtest.fill_model import BASIS_POINTS
from packages.backtest.phases import (
    ORDER_EXECUTION,
    POSITION_AND_CASH_UPDATE,
    BacktestInputError,
)
from packages.indicators import Candle
from packages.indicators.series import require_candle_order

#: Версия формул всего набора (`§11.2`: «с единицей и версией формулы»). Одна на модуль намеренно:
#: правка любой формулы меняет числа прогона целиком, и версий «половина набора по старой формуле»
#: допустить нельзя. Версия попадает в каждую метрику, каждый ряд и каждый стресс-срез.
FORMULA_VERSION: Final = "backtest.metrics/1"

#: Единицы метрик — закрытый перечень: метрика без единицы невозможна, ровно это и требует строка
#: `§11.2` про сохранение метрик. `ratio` — безразмерная доля (0.12 = +12 %), `ratio_per_year` —
#: годовая ставка, `ratio_per_observation` — доля на одно наблюдение доходности, `days` — календарные
#: сутки (дробные), `bars` — свечи ряда, `basis_points` — базисные пункты.
METRIC_UNITS: Final[frozenset[str]] = frozenset(
    {
        "ratio",
        "ratio_per_year",
        "ratio_per_observation",
        "currency",
        "count",
        "bars",
        "days",
        "lots",
        "basis_points",
    }
)

#: Причины отсутствия значения — закрытый перечень. Отсутствие обязано быть названным: нуль вместо
#: просадки при одной сделке или «ноль» вместо Sharpe при нулевом разбросе читались бы как
#: измеренные числа (`TZ` §11 преамбула: результат бэктеста вреден, а не безразличен).
METRIC_ABSENT_REASONS: Final[frozenset[str]] = frozenset(
    {
        "NO_TRADES",
        "NO_GAINS",
        "NO_LOSSES",
        "SINGLE_OBSERVATION",
        "ZERO_DISPERSION",
        "ZERO_DOWNSIDE",
        "ZERO_DRAWDOWN",
        "ZERO_NET_RESULT",
        "NONPOSITIVE_EQUITY",
        "DRAWDOWN_NOT_RECOVERED",
        "NO_PLAN_PRICES",
        "STRESS_VARIANTS_NOT_PROVIDED",
        "STRESS_METRIC_ABSENT",
        "FORMULA_UNDEFINED",
    }
)

#: Формулы скалярных метрик: имя → текст формулы. Текст — не украшение: он попадает в результат
#: прогона, чтобы карточка (`T-506`) показывала, **как** посчитано число, и контракт сверяет перечни
#: ТЗ и кода в обе стороны.
METRIC_FORMULAS: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "return_total": "конечное эквити / начальный капитал − 1",
        "net_result": "конечное эквити − начальный капитал",
        "cagr": (
            "(конечное эквити / начальный капитал) ** (1 / лет) − 1, лет = календарный интервал"
            " ряда / 365 суток в году"
        ),
        "drawdown_max_depth": "минимум по ряду эквити от (эквити / максимум предыдущих эквити) − 1",
        "drawdown_max_duration_bars": (
            "число свечей от пика (или от начального капитала) до дна самой глубокой просадки"
        ),
        "drawdown_max_recovery_days": (
            "календарные сутки от дна самой глубокой просадки до первой свечи, где эквити снова"
            " не ниже пика этой просадки"
        ),
        "volatility_daily": "выборочное стандартное отклонение дневных доходностей (n − 1)",
        "var95_daily": (
            "VaR95 исторический: квантиль дневных доходностей методом ближайшего ранга,"
            " ранг = ceil(n × (100 − 95) %), знак — у самой доходности"
        ),
        "cvar95_daily": "среднее дневных доходностей, не больших VaR95 этого ряда",
        "sharpe": (
            "среднее дневных доходностей / выборочное отклонение × корень из числа наблюдений в"
            " году, без вычета безрисковой ставки"
        ),
        "sortino": (
            "среднее дневных доходностей / среднеквадратичное отрицательных доходностей (n) ×"
            " корень из числа наблюдений в году"
        ),
        "calmar": "CAGR / модуль глубины максимальной просадки",
        "trades_completed": "число завершённых циклов позиции (0 → ≠0 → 0; разворот тоже закрывает)",
        "win_rate": "число циклов с положительным результатом / число завершённых циклов",
        "average_profit": "среднее результатов положительных циклов",
        "average_loss": "среднее результатов отрицательных циклов (знак результата сохраняется)",
        "profit_factor": "сумма положительных результатов / модуль суммы отрицательных результатов",
        "expectancy": "сумма результатов завершённых циклов / их число",
        "average_position_days": (
            "среднее число календарных суток от первой сделки цикла до сделки, закрывшей цикл"
        ),
        "max_consecutive_losses": (
            "максимальная длина подряд идущих завершённых циклов с отрицательным результатом"
        ),
        "slippage_vs_plan_bps": (
            "среднее по исполнениям от (цена − план) / план × 10⁴ для покупки и (план − цена) × 10⁴"
            " / план для продажи; положительное число — хуже плана"
        ),
        "turnover": "сумма модулей (цена × лоты) по всем исполнениям и принудительным закрытиям",
        "time_in_position_share": (
            "число свечей с ненулевой позицией после фазы обновления / общее число свечей ряда"
        ),
        "slippage_stress": (
            "чувствительность к сдвигу проскальзывания модели на ±5 б.п.: разности"
            "метрик «база − ветка» по двум готовым прогонам (положительное число —"
            "ветка хуже базы); считается `stress_slice`"
        ),
        "commissions_total": "сумма комиссий всех исполнений и принудительных закрытий",
        "cost_share_of_result": "суммарные комиссии / модуль результата прогона",
        "open_cycle_lots": "лоты незавершённого цикла позиции в конце прогона",
    }
)

#: Метрики вне буквального перечня `§11.2`: имя → основание. Реестр закрыт: «полезное число» нельзя
#: занести без основания (приём закрытых реестров `ADR-055`, `ADR-039`).
METRIC_ADDITIONS: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "cvar95_daily": (
            "строка `§11.2` называет `VaR95 (исторический)`, отдельной строки для CVaR95 "
            "нет; метрика заведена как ожидание хвоста за этим VaR95: без него «один редкий "
            "убыток» и «постоянный хвост той же глубины» дают одно и то же число, а строка "
            "раздела «риск» читается как набор измерений; при правке набора убирается "
            "вместе с позицией `ADR-060` п. 3"
        ),
        "net_result": (
            "строка «доля издержек в P&L-результате» называет результат в деньгах; выводить его"
            " второй раз из отношения было бы второй формулой"
        ),
        "open_cycle_lots": (
            "цикл, не вернувший позицию в ноль, сделкой не является, но обязан быть назван числом,"
            " а не промолчан"
        ),
    }
)

#: Единицы метрик набора: имя → единица. Отдельно от формул намеренно: единица — часть подписи
#: метрики, её правка заметнее, чем правка текста формулы.
METRIC_UNITS_BY_NAME: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "return_total": "ratio",
        "net_result": "currency",
        "cagr": "ratio_per_year",
        "drawdown_max_depth": "ratio",
        "drawdown_max_duration_bars": "bars",
        "drawdown_max_recovery_days": "days",
        "volatility_daily": "ratio_per_observation",
        "var95_daily": "ratio_per_observation",
        "cvar95_daily": "ratio_per_observation",
        "sharpe": "ratio",
        "sortino": "ratio",
        "calmar": "ratio_per_year",
        "trades_completed": "count",
        "win_rate": "ratio",
        "average_profit": "currency",
        "average_loss": "currency",
        "profit_factor": "ratio",
        "expectancy": "currency",
        "average_position_days": "days",
        "max_consecutive_losses": "count",
        "slippage_vs_plan_bps": "basis_points",
        "turnover": "currency",
        "time_in_position_share": "ratio",
        "slippage_stress": "ratio",
        "commissions_total": "currency",
        "cost_share_of_result": "ratio",
        "open_cycle_lots": "lots",
    }
)

#: Ряды, из которых считаются скалярные метрики. Это не «лишние метрики»: без названного ряда
#: просадку, месячные доходности и VaR нельзя было бы сверить с эталоном.
METRIC_SERIES_FORMULAS: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "equity_curve": (
            "эквити на свече = кэш после фазы обновления позиции/кэша + лоты позиции × цена"
            " закрытия этой свечи"
        ),
        "monthly_returns": (
            "по календарным месяцам ряда: эквити последней свечи месяца / эквити базы месяца − 1;"
            " база первого месяца — начальный капитал, база следующего — последнее эквити"
            " предыдущего месяца ряда"
        ),
        "daily_returns": (
            "по календарным дням ряда: эквити последней свечи дня / эквити предыдущего дня − 1"
            " (носитель наблюдений для волатильности, VaR95/CVaR95, Sharpe и Sortino)"
        ),
    }
)

METRIC_NAMES: Final[frozenset[str]] = frozenset(METRIC_FORMULAS)
METRIC_SERIES_NAMES: Final[frozenset[str]] = frozenset(METRIC_SERIES_FORMULAS)

#: Ряды, которых раздел «Метрики» `§11.2` отдельной строкой не называет, и основание, почему они
#: напечатаны. Читается контрактом среза как закрытый перечень «лишнего»: новый ряд нельзя
#: завести молча, а без этих двух «глубина и длительность» и «волатильность дневных доходностей»
#: нельзя пересчитать по числам отчёта (`ADR-060` п. 3).
METRIC_SERIES_ADDITIONS: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "equity_curve": (
            "строка `§11.2` требует просадку (глубину, длительность и дни восстановления);"
            " рядом эквити держится и граница пика, и граница восстановления, и группировки по"
            " месяцам: без него метрика остаётся числом без проверки"
        ),
        "daily_returns": (
            "строка `§11.2` называет «волатильность дневных доходностей», VaR95, Sharpe и"
            " Sortino: это один и тот же набор наблюдений, и ряд напечатан, чтобы формулу"
            " каждого отношения можно было сверить руками"
        ),
    }
)

#: Шаг обязательного стресс-среза: `§11.2` называет его числом («чувствительность к
#: `slippage_bps ±5`»). Это **шаг** среза, а не проскальзывание модели: значение модели задаёт
#: оператор (`ADR-059` п. 4), и второго числа проскальзывания в этом модуле нет.
STRESS_SHIFT_BASIS_POINTS: Final = Decimal("5")

#: Число календарных суток в году для годовой ставки (`cagr`). Прочтение названо `ADR-060` п. 5:
#: альтернатива «лет по торговым свечам» не подставлена, потому что торговый календарь биржи отнести
#: некуда — каталога инструментов нет (`T-205`), а «годы из числа свечей» сделали бы CAGR зависимым
#: от выбранного интервала ряда.
DAYS_PER_YEAR: Final = Decimal("365")

#: Секунд в сутках — перевод моментов следа прогона в дробные сутки (единица `days` для строк
#: «в днях восстановления» и «средняя длительность позиции»).
SECONDS_PER_DAY: Final = Decimal("86400")

#: Доверительная вероятность VaR95 — из написания строки `§11.2` («VaR95 (исторический)»).
VAR_CONFIDENCE_PERCENT: Final = Decimal("95")

#: Контекст арифметики модуля — один на весь набор (приём `ADR-056` п. 4: второй контекст дал бы
#: вторую точку округления). Нужен нелинейным операциям: `sqrt` и `power`.
METRIC_PRECISION: Final = 34
METRIC_CONTEXT: Final = Context(prec=METRIC_PRECISION, rounding=ROUND_HALF_EVEN)


# --- форма ответа ------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class MetricValue:
    """Скалярная метрика со значением или с названной причиной отсутствия.

    `unit` и `formula_version` обязан нести каждый экземпляр: на этом держится строка `§11.2` о
    сохранении метрик «с единицей и версией формулы». `formula` — текст формулы из закрытого реестра:
    результат прогона читается без обращения к исходнику.
    """

    name: str
    value: Decimal | None
    unit: str
    formula_version: str
    formula: str
    absent_reason: str | None


@dataclass(frozen=True, slots=True)
class MetricPoint:
    """Одна точка ряда: метка (момент свечи, месяц или календарный день) и значение."""

    label: str
    value: Decimal


@dataclass(frozen=True, slots=True)
class MetricSeries:
    """Ряд метрик (`equity_curve`, `monthly_returns`, `daily_returns`) с единицей и версией формулы.

    Пустой ряд обязан сопровождаться причиной: «месячных доходностей нет» и «расчёт не состоялся,
    потому что база месяца неположительна» — разные утверждения.
    """

    name: str
    unit: str
    formula_version: str
    formula: str
    points: tuple[MetricPoint, ...]
    absent_reason: str | None


@dataclass(frozen=True, slots=True)
class MetricsReport:
    """Итог расчёта: скалярный набор замкнут (`METRIC_NAMES`), ряды — `METRIC_SERIES_NAMES`.

    Начальный капитал и число наблюдений в году повторяются в отчёте: без них доли доходности и
    годовую ставку нельзя пересобрать вручную, а `BacktestRun` их не несёт — носитель конфигурации
    прогона относится к половине хранения (`ADR-060` п. 1).
    """

    run_uid: str
    bars: int
    initial_equity: Decimal
    annual_observations: Decimal
    formula_version: str
    scalars: tuple[MetricValue, ...]
    series: tuple[MetricSeries, ...]


@dataclass(frozen=True, slots=True)
class StressVariant:
    """Одна ветка стресс-среза: сдвиг проскальзывания модели и разности метрик относительно базы."""

    label: str
    shift_bps: Decimal
    deltas: tuple[MetricValue, ...]


@dataclass(frozen=True, slots=True)
class StressSlice:
    """Обязательный «стресс-срез» `§11.2`: тот же прогон при проскальзывании модели ± шаг.

    Модуль не пересобирает модель и не гоняет движок: он получает **два готовых отчёта** и считает
    разности. Значение проскальзывания принадлежит модели (`ADR-059` п. 4), поэтому второй копии
    числа здесь нет: `shift_bps` называет вызывающий слой, который и запускал прогоны.
    """

    formula_version: str
    required_shift_bps: Decimal
    base: MetricsReport
    variants: tuple[StressVariant, ...]


# --- формы разбора следа -----------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _BarState:
    """Состояние прогона на свече: кэш и позиция **после** фазы обновления плюс эквити.

    Строка выбрана из `run.phase_trace`, а не пересчитана: второй накопитель кэша в метриках был бы
    вторым носителем тех же денег, и расхождение с книгой движка стало бы невидимым.
    """

    bar_index: int
    bar_ts: datetime
    cash: Decimal
    position_lots: int
    close: Decimal
    equity: Decimal


@dataclass(frozen=True, slots=True)
class _TradeEvent:
    """Исполнение или принудительное закрытие в порядке очереди прогона."""

    bar_index: int
    bar_ts: datetime
    side: str
    price: Decimal
    lots: int
    commission: Decimal
    sequence: int
    forced: bool


@dataclass(frozen=True, slots=True)
class _OpenCycle:
    """Открытый цикл позиции: момент первой сделки и накопленный денежный поток.

    Отдельная форма нужна, чтобы «цикла нет» (`None`) отличалось от «цикл есть, но данных о
    нём нет»: второй формы в метриках быть не может, иначе момент открытия сделки стал бы
    опциональным.
    """

    opened_at: datetime
    flows: Decimal


@dataclass(frozen=True, slots=True)
class _RoundTrip:
    """Завершённый цикл позиции: момент открытия, момент закрытия и признанный результат."""

    opened_at: datetime
    closed_at: datetime
    result: Decimal


# --- предпосылки -------------------------------------------------------------------------


def _require_inputs(
    run: BacktestRun,
    rows: Sequence[Candle],
    *,
    initial_equity: Decimal,
    annual_observations: Decimal,
) -> None:
    """Проверить форму входов.

    Отказ — не «валидация ради валидации»: метрики на несогласованных входах дали бы правдоподобные
    числа из двух разных прогонов, и зелёный CI утверждал бы неверные числа.
    """
    if not isinstance(initial_equity, Decimal) or not initial_equity.is_finite():
        raise BacktestInputError(
            f"начальный капитал обязан быть конечным Decimal "
            f"(TZ §15: float для денег запрещён), получено {initial_equity!r}"
        )
    if initial_equity <= 0:
        raise BacktestInputError(
            f"начальный капитал прогона обязан быть положительным, получено {initial_equity}: "
            "при нулевом капитале доля доходности неопределима (деление на ноль)"
        )
    if not isinstance(annual_observations, Decimal) or not annual_observations.is_finite():
        raise BacktestInputError(
            f"число наблюдений в году обязано быть конечным Decimal "
            f"(TZ §15: float для денег запрещён), получено {annual_observations!r}"
        )
    if annual_observations <= 0:
        raise BacktestInputError(
            f"число наблюдений доходности в году обязано быть положительным, "
            f"получено {annual_observations}"
        )
    if not rows:
        raise BacktestInputError("ряд свечей пуст: эквити строить не по чему")
    if run.bars != len(rows):
        raise BacktestInputError(
            f"прогон на {run.bars} свечей, а ряд из {len(rows)} свечей: метрики по такому"
            " несогласованному входу посчитали бы эквити одного прогона по ценам другого"
        )
    if run.interval != rows[0].interval:
        raise BacktestInputError(
            f"интервал прогона {run.interval!r} не равен интервалу ряда {rows[0].interval!r}"
        )
    require_candle_order(tuple(rows))


def _require_trace_matches_row(run: BacktestRun, rows: Sequence[Candle]) -> None:
    """След прогона обязан относиться к тому же ряду: момент каждой строки следа сверяется со свечой.

    Отказ держит главную подмену: `BacktestRun` — неизменяемый набор полей, его можно собрать руками
    из следа одного прогона и цен другого, и тогда «эквити» стало бы смесью двух прогонов.
    """
    for record in run.phase_trace:
        if record.bar_index < 0 or record.bar_index >= len(rows):
            raise BacktestInputError(
                f"строка следа с баром {record.bar_index} вне ряда из {len(rows)} свечей"
            )
        if record.bar_ts != rows[record.bar_index].ts:
            raise BacktestInputError(
                f"строка следа фазы {record.phase!r} на баре {record.bar_index} датирована"
                f" {record.bar_ts.isoformat()}, а свеча ряда там же датирована"
                f" {rows[record.bar_index].ts.isoformat()}"
            )


def _bar_states(run: BacktestRun, rows: Sequence[Candle]) -> tuple[_BarState, ...]:
    """Собрать состояние на каждой свече из строк следа фазы «обновление позиции/кэша».

    Берётся ровно та фаза, которой ТЗ поручает менять позицию и кэш (`ADR-057` п. 2): строки более
    ранних фаз того же бара показывают состояние до исполнений и для эквити не годятся. Дублирующая
    строка или пропущенная фаза — отказ: метрики не выбирают «одну из двух» молча.
    """
    states: dict[int, _BarState] = {}
    for record in run.phase_trace:
        if record.phase != POSITION_AND_CASH_UPDATE:
            continue
        if record.bar_index in states:
            raise BacktestInputError(
                f"строка фазы {POSITION_AND_CASH_UPDATE!r} на баре {record.bar_index} встречается"
                " в следе дважды: какое из двух состояний считать итогом свечи — неизвестно"
            )
        row = rows[record.bar_index]
        states[record.bar_index] = _BarState(
            bar_index=record.bar_index,
            bar_ts=record.bar_ts,
            cash=record.cash_after,
            position_lots=record.position_after,
            close=row.close,
            equity=record.cash_after + record.position_after * row.close,
        )
    if len(states) != run.bars:
        raise BacktestInputError(
            f"строк фазы {POSITION_AND_CASH_UPDATE!r} в следе {len(states)}, а свечей прогона"
            f" {run.bars}: ряд эквити был бы короче прогона"
        )
    ordered = tuple(states[index] for index in range(run.bars))
    last = ordered[-1]
    if last.cash != run.cash or last.position_lots != run.position_lots:
        raise BacktestInputError(
            f"кэш и позиция последней свечи следа ({last.cash}, {last.position_lots} л.) не равны"
            f" итогу прогона ({run.cash}, {run.position_lots} л.): след и итог взяты из разных"
            " прогонов"
        )
    return ordered


def _carried_position(run: BacktestRun, bar_index: int) -> int | None:
    """Позиция, **внесённая** в бар: строка следа фазы «исполнение заявок» этого бара.

    Строка показывает состояние до исполнений своего бара: движок снимает состояния фаз после фазы
    (`ADR-057` п. 2), а вердикты модели применяет следующей фазой — «обновление позиции/кэша»
    (`ADR-059` п. 6). Поэтому одна она для принудительного выхода не годится: она называет только
    начало бара.

    `None` — строки в следе нет. У эталонного прогона фаза исполнения есть у каждого бара, значит
    отсутствующая строка — след, собранный руками, а не «фаза ничего не делала».
    """
    for record in run.phase_trace:
        if record.bar_index == bar_index and record.phase == ORDER_EXECUTION:
            return record.position_after
    return None


def _bar_fill_delta(run: BacktestRun, bar_index: int) -> int:
    """Дельта позиции от исполнений **одного** бара: те же строки `fills`, что читают сделочные метрики.

    Это не вторая книга позиции: накопителя по ряду здесь нет, чтение — одна свеча, а ряд эквити
    по-прежнему строится только следам фазы обновления (`ADR-060` п. 4, проба
    `test_metrics_reference_построитель_состояний_не_ведёт_вторую_книгу`). Знак — как у книги
    движка: покупка прибавляет лоты, продажа отнимает.

    Принудительное закрытие в дельту не входит: иначе выход закрывал бы сам себя и его объём
    сверялся бы с числом, которое он же и породил.
    """
    return sum(
        fill.lots if fill.side == "buy" else -fill.lots
        for fill in run.fills
        if fill.bar_index == bar_index
    )


def _forced_exit_side(
    run: BacktestRun, states: Sequence[_BarState], exit_: AppliedForcedExit
) -> str:
    """Сторона принудительного закрытия — по позиции **на момент** закрытия, а не «до» бара.

    Движок выбирает сторону по знаку позиции после исполнений этого же бара и закрывает ровно её
    (`ADR-059` п. 6), поэтому легален и прогон, где одна лимитная заявка на границе прекращения
    торгов открывает позицию и тут же закрывается выходом с пометкой `forced_exit` на том же баре:
    закрываемая позиция порождена исполнениями этого бара, а не позицией, внесённой в него.
    Прежняя правка читала одну строку фазы исполнения — то есть позицию «до» баровых исполнений —
    и отвергала такой легальный прогон как «выход при нулевой позиции» (`ADR-063` п. 1).

    Отсюда одна точка сборки: позиция, внесённая в бар (`_carried_position`), плюс дельта
    исполнений этого же бара (`_bar_fill_delta`). Итоговая позиция обязана обнулиться к концу бара
    (`ADR-059` п. 6: выход закрывает позицию целиком, а исполнений после выхода в баре нет), и это
    сверяется со строкой фазы обновления того же бара — той же, что строит ряд эквити.

    Четыре отказа, каждый называет свою связку:
    1. строки фазы исполнения на баре нет — начало бара восстановить нечем;
    2. позиция на момент закрытия нулевая — выход без позиции, дефект следа (`ADR-059` п. 6):
       ни позицией, внесённой в бар, ни исполнениями этого бара закрывать нечего;
    3. объём выхода не равен модулю этой позиции;
    4. бар после закрытия не обнулился — строка выхода и итог бара взяты из разных прогонов.
    """
    carried = _carried_position(run, exit_.bar_index)
    if carried is None:
        raise BacktestInputError(
            f"в следе нет строки фазы {ORDER_EXECUTION!r} на баре {exit_.bar_index}: позицию,"
            " внесённую в бар, восстановить нечем — сторону принудительного закрытия вывести не из"
            " чего"
        )
    delta = _bar_fill_delta(run, exit_.bar_index)
    position = carried + delta
    if position == 0:
        raise BacktestInputError(
            f"принудительное закрытие на баре {exit_.bar_index} при нулевой позиции: выход без"
            f" позиции — дефект следа (`ADR-059` п. 6): ни позицией, внесённой в бар ({carried} л.),"
            f" ни исполнениями этого бара ({delta} л.) закрывать нечего"
        )
    if abs(position) != exit_.lots:
        raise BacktestInputError(
            f"объём принудительного закрытия ({exit_.lots} л.) не равен позиции следа"
            f" ({position} л.) на баре {exit_.bar_index}: след и итог закрытия относятся к разным"
            " прогонам"
        )
    settled = states[exit_.bar_index].position_lots
    if settled != 0:
        raise BacktestInputError(
            f"принудительное закрытие на баре {exit_.bar_index} не обнулило позицию следа: после"
            f" бара осталось {settled} л. — строка выхода и строка фазы"
            f" {POSITION_AND_CASH_UPDATE!r} относятся к разным прогонам"
        )
    return "sell" if position > 0 else "buy"


def _trade_events(run: BacktestRun, states: Sequence[_BarState]) -> tuple[_TradeEvent, ...]:
    """Исполнения и принудительные закрытия в порядке прогона.

    Принудительное закрытие идёт после исполнений того же бара — ровно так, как его исполняет движок
    (`ADR-059` п. 6: позицию закрывают уже исполненные сделки). Порядок важен и для циклов: закрытие
    до исполнений бара перекроило бы момент закрытия цикла. `states` нужны одной сверке — итог бара
    после выхода обязан быть нулевым (`ADR-063` п. 2).
    """
    events: list[_TradeEvent] = []
    for fill in run.fills:
        events.append(
            _TradeEvent(
                bar_index=fill.bar_index,
                bar_ts=fill.bar_ts,
                side=fill.side,
                price=fill.price,
                lots=fill.lots,
                commission=fill.commission,
                sequence=fill.sequence,
                forced=False,
            )
        )
    for exit_ in run.forced_exits:
        events.append(
            _TradeEvent(
                bar_index=exit_.bar_index,
                bar_ts=exit_.bar_ts,
                side=_forced_exit_side(run, states, exit_),
                price=exit_.price,
                lots=exit_.lots,
                commission=exit_.commission,
                sequence=-1,
                forced=True,
            )
        )
    return tuple(
        sorted(
            events,
            key=lambda event: (event.bar_index, 1 if event.forced else 0, event.sequence),
        )
    )


def _require_cash_identity(
    events: Sequence[_TradeEvent],
    states: Sequence[_BarState],
    initial_equity: Decimal,
) -> None:
    """Денежный поток исполнений обязан равняться изменению кэша из следа.

    Это не «перепроверка арифметики ради арифметики»: если след и список исполнений разъехались
    (след изменён, исполнения добавлены вручную), метрики эквити считались бы по одному следу, а
    сделочные числа — по другим событиям, и отчёт показал бы два разных прогона под одним именем.
    """
    flows = Decimal("0")
    for event in events:
        gross = event.price * event.lots
        signed = gross if event.side == "sell" else -gross
        flows += signed - event.commission
    expected = states[-1].cash - initial_equity
    if flows != expected:
        raise BacktestInputError(
            f"денежный поток исполнений ({flows}) не равен изменению кэша из следа ({expected}):"
            " след прогона и список исполнений относятся к разным прогонам"
        )


# --- плановая цена заявки ----------------------------------------------------------------


def _plan_price(run: BacktestRun, rows: Sequence[Candle], sequence: int) -> Decimal | None:
    """Плановая цена исполнения: цена, которую стратегия назвала или видела в момент решения.

    Лимитная заявка называет цену сама (`limit_price` намерения `§2.3`) — сравнение идёт с ней. У
    рыночной заявки цены нет, и планом считается закрытие **последнего закрытого бара** того бара, на
    котором заявка была выпущена: именно это закрытие стратегия видела на фазе решения (`ADR-057`
    п. 2), а открытие бара исполнения — уже следствие. Прочтение названо `ADR-060` п. 5; альтернатива
    «план = открытие бара исполнения» не подставлена.

    `None` — плана нет: заявка выпущена до первого закрытого бара, сравнивать не с чем. Подмены
    «проскальзывание ноль» здесь нет.
    """
    order = next((item for item in run.orders if item.sequence == sequence), None)
    if order is None:
        return None
    intent = order.intent
    if intent.order_type == "limit" and intent.limit_price is not None:
        return intent.limit_price
    decision = next((item for item in run.decisions if item.bar_ts == order.placed_at_bar), None)
    if decision is None or decision.closed_bar_count < 1:
        return None
    return rows[decision.closed_bar_count - 1].close


# --- ряды --------------------------------------------------------------------------------


def _month_label(moment: datetime) -> str:
    return f"{moment.year:04d}-{moment.month:02d}"


def _day_label(moment: datetime) -> str:
    return moment.date().isoformat()


def _period_groups(
    states: Sequence[_BarState], *, label: Callable[[datetime], str]
) -> list[tuple[str, _BarState]]:
    """Последняя свеча каждого периода: метку даёт `label`, порядок групп — порядок ряда.

    Месяцы и дни без свечей в ряд не попадают и базой следующего периода не становятся: ряд датасета
    датасета может иметь разрывы истории (половина `T-206`), а выдумывать эквити
    пропущенного периода метрики не вправе. Граница названа `ADR-060` п. 7.
    """
    groups: list[tuple[str, _BarState]] = []
    for state in states:
        current = label(state.bar_ts)
        if groups and groups[-1][0] == current:
            groups[-1] = (current, state)
        else:
            groups.append((current, state))
    return groups


def _ratios(
    groups: Sequence[tuple[str, _BarState]], initial_equity: Decimal
) -> tuple[list[MetricPoint], str | None]:
    """Доходности по периодам: база первого периода — начальный капитал, дальше — прежнее эквити.

    Неположительная база — отказ всего ряда с причиной: при обнулённом или отрицательном эквити
    отношение «доходность периода» теряет смысл (это граница формулы, а не вырожденный случай,
    который можно закрыть нулём).
    """
    points: list[MetricPoint] = []
    base = initial_equity
    for group_label, state in groups:
        if base <= 0:
            return [], "NONPOSITIVE_EQUITY"
        points.append(MetricPoint(label=group_label, value=state.equity / base - Decimal(1)))
        base = state.equity
    return points, None


def _series(
    name: str,
    points: Sequence[MetricPoint],
    *,
    unit: str,
    absent_reason: str | None = None,
) -> MetricSeries:
    """Собрать ряд: у пустого ряда обязан быть названа причина отсутствия расчёта."""
    if not points and absent_reason is None:
        raise BacktestInputError(f"ряд {name!r} пуст, а причина отсутствия расчёта не названа")
    if points and absent_reason is not None:
        raise BacktestInputError(f"ряд {name!r} непуст, но у него названа причина отсутствия")
    return MetricSeries(
        name=name,
        unit=unit,
        formula_version=FORMULA_VERSION,
        formula=METRIC_SERIES_FORMULAS[name],
        points=tuple(points),
        absent_reason=absent_reason,
    )


# --- распределения -----------------------------------------------------------------------


def _mean(values: Sequence[Decimal]) -> Decimal:
    return sum(values, Decimal("0")) / Decimal(len(values))


def _root(value: Decimal) -> Decimal | None:
    try:
        return METRIC_CONTEXT.sqrt(value)
    except (InvalidOperation, Overflow):
        return None


def _stdev(values: Sequence[Decimal], *, ddof: int) -> Decimal | None:
    """Отклонение: выборочное (`ddof = 1`) или по популяции (`ddof = 0`).

    `None` — наблюдений меньше, чем нужно для этого знаменателя: выборочное отклонение одной
    доходности неопределимо, а подставить вместо него нуль значило бы объявить «риска нет».
    """
    if len(values) <= ddof:
        return None
    average = _mean(values)
    total = sum(((value - average) ** 2 for value in values), Decimal("0"))
    return _root(total / Decimal(len(values) - ddof))


def _downside_deviation(values: Sequence[Decimal]) -> Decimal | None:
    """Среднеквадратичное отрицательных доходностей (знаменатель `n`, отсутствие убытков — ноль).

    Отрицательные доходности входят в числитель, а нулевые и положительные дают ноль, поэтому
    «нормального» разброса у прогона без убытков нет: он даёт `0`, и точка деления обязана вернуть
    `ZERO_DOWNSIDE`, а не бесконечный Sharpe.
    """
    if not values:
        return None
    total = sum((value * value for value in values if value < 0), Decimal("0"))
    return _root(total / Decimal(len(values)))


def _var_rank(count: int) -> int:
    """Ранг квантиля методом ближайшего ранга: `ceil(n × (100 − 95) %)`, не меньше одной точки.

    Число 95 читается из написания `VaR95` строкой `§11.2`. Интерполяции между соседними
    наблюдениями нет: второе правило выбора точки ТЗ не называет, а интерполяция или
    «средний ранг» сделали бы VaR зависимым от метода выбора точки.
    """
    alpha = Decimal(100) - VAR_CONFIDENCE_PERCENT
    if alpha != alpha.to_integral_value():
        raise BacktestInputError(f"доверительная вероятность {VAR_CONFIDENCE_PERCENT} не целая")
    rank = -(-(count * int(alpha)) // 100)
    return max(1, min(rank, count))


# --- циклы позиции -----------------------------------------------------------------------


def _round_trips(events: Sequence[_TradeEvent]) -> tuple[tuple[_RoundTrip, ...], int]:
    """Разбить исполнения на завершённые циклы позиции.

    Цикл — путь позиции от нуля до нуля: «сделка» в смысле `§11.2` («число сделок», «win rate»,
    «средняя длительность позиции»). Результат цикла — **его денежный поток целиком**: пока позиция
    вернулась в ноль, все деньги цикла уже в кэше, а средняя цена позиции нигде не пересчитывается
    второй раз (книга одна — `Ledger`, `ADR-059` п. 1).

    Разворот через ноль закрывает предыдущий цикл на этом же исполнении: результатом закрытой части
    считается денежный поток исполнения за вычетом стоимости оставшейся позиции, открытой по цене
    этого исполнения, а новый цикл открывается с этой же стоимости со знаком «наоборот» (сумма
    результатов циклов плюс поток незавершённого цикла равна изменению кэша — проверяет
    `_require_cash_identity`). Цикл, не вернувший позицию в ноль, сделкой не считается.
    Цикл держится типом `_OpenCycle`: момент открытия есть только у открытого цикла,
    поэтому «цикла нет» и «цикл открыт, но момента открытия нет» — разные состояния.
    """
    trips: list[_RoundTrip] = []
    cycle: _OpenCycle | None = None
    position = 0
    for event in events:
        delta = event.lots if event.side == "buy" else -event.lots
        gross = event.price * event.lots
        cash_flow = (gross if event.side == "sell" else -gross) - event.commission
        if cycle is None:
            cycle = _OpenCycle(opened_at=event.bar_ts, flows=cash_flow)
            position = delta
            continue
        flipped = position + delta
        if flipped == 0:
            trips.append(
                _RoundTrip(
                    opened_at=cycle.opened_at,
                    closed_at=event.bar_ts,
                    result=cycle.flows + cash_flow,
                )
            )
            cycle = None
            position = 0
            continue
        if (flipped > 0) == (position > 0):
            cycle = _OpenCycle(opened_at=cycle.opened_at, flows=cycle.flows + cash_flow)
            position = flipped
            continue
        # разворот через ноль: цикл закрывается на этом исполнении, остаток открывает новый
        trips.append(
            _RoundTrip(
                opened_at=cycle.opened_at,
                closed_at=event.bar_ts,
                result=cycle.flows + cash_flow + event.price * flipped,
            )
        )
        position = flipped
        cycle = _OpenCycle(opened_at=event.bar_ts, flows=-event.price * flipped)
    return tuple(trips), position


def _days_between(start: datetime, end: datetime) -> Decimal:
    """Длительность в дробных календарных сутках, без `float` (`TZ` §15).

    Поля `timedelta` складываются в `Decimal` напрямую: `total_seconds()` возвращает
    `float`, и на длинном ряде (`DAY`/`WEEK` за несколько лет) он дал бы двоичную
    погрешность в числе суток, то есть в метрике с единицей `days`.
    """
    delta = end - start
    whole = delta.days * 86_400 + delta.seconds
    return (Decimal(whole) + Decimal(delta.microseconds) / Decimal(1_000_000)) / SECONDS_PER_DAY


# --- сборки метрик -----------------------------------------------------------------------


def _scalar(
    name: str,
    value: Decimal | None,
    *,
    reason: str | None = None,
    unit: str | None = None,
) -> MetricValue:
    """Собрать метрику только закрытого набора: имена, единицы и причины читаются из реестров.

    Новое имя метрики вне `METRIC_FORMULAS` красится здесь, а не молчаливой строкой в
    отчёте: ровно поэтому закрытый перечень читается и контрактом.
    """
    if name not in METRIC_FORMULAS:
        raise BacktestInputError(f"метрика {name!r} вне закрытого перечня формул модуля")
    if value is None and reason not in METRIC_ABSENT_REASONS:
        raise BacktestInputError(
            f"отсутствие значения метрики {name!r} не объяснено причиной из `METRIC_ABSENT_REASONS`"
        )
    resolved = unit if unit is not None else METRIC_UNITS_BY_NAME[name]
    if resolved not in METRIC_UNITS:
        raise BacktestInputError(f"единица {resolved!r} вне закрытого перечня `METRIC_UNITS`")
    return MetricValue(
        name=name,
        value=value,
        unit=resolved,
        formula_version=FORMULA_VERSION,
        formula=METRIC_FORMULAS[name],
        absent_reason=None if value is not None else reason,
    )


def _drawdown(
    states: Sequence[_BarState], initial_equity: Decimal
) -> tuple[Decimal, int, Decimal | None, str | None]:
    """Глубина, длительность (в свечах) и восстановление (в сутках) максимальной просадки.

    Пиком считается и начальный капитал: прогон, ушедший в минус с первой свечи, обязан показывать
    просадку от вложенного капитала, а не от первой свечи. Отсчёт длительности даёт свеча после пика,
    поэтому пик «до первой свечи» даёт длительность от первой свечи включительно. Не восстановленная
    к концу ряда просадка — отсутствующее значение с причиной, а не «ноль суток»: «восстановления не
    было» и «восстановилось сразу» — разные утверждения.
    """
    peak = initial_equity
    peak_index = -1
    depth = Decimal("0")
    duration_bars = 0
    trough: _BarState | None = None
    for state in states:
        if state.equity > peak:
            peak = state.equity
            peak_index = state.bar_index
            continue
        current_depth = state.equity / peak - Decimal(1)
        if current_depth < depth:
            depth = current_depth
            duration_bars = state.bar_index - peak_index
            trough = state
    if trough is None:
        return Decimal("0"), 0, None, "ZERO_DRAWDOWN"
    recovery_level = trough.equity / (depth + Decimal(1))
    for state in states[trough.bar_index + 1 :]:
        if state.equity >= recovery_level:
            return depth, duration_bars, _days_between(trough.bar_ts, state.bar_ts), None
    return depth, duration_bars, None, "DRAWDOWN_NOT_RECOVERED"


def _slippage_metric(
    run: BacktestRun, rows: Sequence[Candle], events: Sequence[_TradeEvent]
) -> MetricValue:
    """Среднее проскальзывание исполнений против плана заявки в б.п.

    Знак: положительно — хуже плана. Исполнения без плановой цены в среднее не входят (они не
    измеримы), принудительное закрытие тоже: у выхода нет заявки стратегии и плана нет вовсе.
    Если исполнений нет вовсе — причина `NO_TRADES`: «нечего измерять» отличается от
    «исполнения есть, но плана у них нет» (`NO_PLAN_PRICES`).
    """
    values: list[Decimal] = []
    for event in events:
        if event.forced:
            continue
        plan = _plan_price(run, rows, event.sequence)
        if plan is None or plan <= 0:
            continue
        diff = event.price - plan if event.side == "buy" else plan - event.price
        values.append(diff / plan * BASIS_POINTS)
    if not events:
        return _scalar("slippage_vs_plan_bps", None, reason="NO_TRADES")
    if not values:
        return _scalar("slippage_vs_plan_bps", None, reason="NO_PLAN_PRICES")
    return _scalar("slippage_vs_plan_bps", _mean(values))


def _trade_metrics(trips: Sequence[_RoundTrip]) -> tuple[MetricValue, ...]:
    """Сделочные метрики по завершённым циклам.

    «Сделка» — завершённый цикл позиции, поэтому «0 сделок» и «одна сделка» различимы: при нуле
    циклов `trades_completed` остаётся нулём (измеренное число), а win rate и expectancy отсутствуют
    с причиной `NO_TRADES`. Цикл с результатом ровно ноль не является ни прибыльным, ни
    убыточным:
    он остаётся в знаменателе win rate, но не попадает в средний профит и средний убыток — иначе
    «прогон без убытков» получил бы средний убыток из нулей.
    """
    if not trips:
        return (
            _scalar("win_rate", None, reason="NO_TRADES"),
            _scalar("average_profit", None, reason="NO_TRADES"),
            _scalar("average_loss", None, reason="NO_TRADES"),
            _scalar("profit_factor", None, reason="NO_TRADES"),
            _scalar("expectancy", None, reason="NO_TRADES"),
            _scalar("average_position_days", None, reason="NO_TRADES"),
            _scalar("max_consecutive_losses", Decimal(0)),
        )
    gains = [trip.result for trip in trips if trip.result > 0]
    losses = [trip.result for trip in trips if trip.result < 0]
    streak = 0
    best_streak = 0
    for trip in trips:
        streak = streak + 1 if trip.result < 0 else 0
        best_streak = max(best_streak, streak)
    metrics: list[MetricValue] = [
        _scalar("win_rate", Decimal(len(gains)) / Decimal(len(trips))),
        (
            _scalar("average_profit", _mean(gains))
            if gains
            else _scalar("average_profit", None, reason="NO_GAINS")
        ),
        (
            _scalar("average_loss", _mean(losses))
            if losses
            else _scalar("average_loss", None, reason="NO_LOSSES")
        ),
        (
            _scalar("profit_factor", sum(gains, Decimal("0")) / abs(sum(losses, Decimal("0"))))
            if losses
            else _scalar("profit_factor", None, reason="NO_LOSSES")
        ),
        _scalar(
            "expectancy",
            sum((trip.result for trip in trips), Decimal("0")) / Decimal(len(trips)),
        ),
        _scalar(
            "average_position_days",
            _mean([_days_between(trip.opened_at, trip.closed_at) for trip in trips]),
        ),
        _scalar("max_consecutive_losses", Decimal(best_streak)),
    ]
    return tuple(metrics)


def _cagr_metric(
    initial_equity: Decimal, final_equity: Decimal, states: Sequence[_BarState]
) -> MetricValue:
    """Годовая ставка за календарный интервал ряда (`§11.2` называет метрику «CAGR»).

    Знаменатель года — 365 календарных суток: торгового календаря биржи в репозитории нет
    (каталог инструментов — `T-205`), а «лет» как число торговых свечей сделало бы годовую ставку
    зависимой от выбранного интервала ряда.
    """
    if initial_equity <= 0 or final_equity <= 0:
        return _scalar("cagr", None, reason="NONPOSITIVE_EQUITY")
    span_days = _days_between(states[0].bar_ts, states[-1].bar_ts)
    if span_days <= 0:
        return _scalar("cagr", None, reason="SINGLE_OBSERVATION")
    exponent = Decimal(1) / (span_days / DAYS_PER_YEAR)
    try:
        grown = METRIC_CONTEXT.power(final_equity / initial_equity, exponent)
    except (InvalidOperation, Overflow):
        return _scalar("cagr", None, reason="FORMULA_UNDEFINED")
    return _scalar("cagr", grown - Decimal(1))


def _dispersion_metrics(
    daily: Sequence[Decimal],
    annual_observations: Decimal,
    *,
    empty_reason: str,
) -> tuple[MetricValue, ...]:
    """Метрики распределения дневных доходностей: волатильность, VaR95, CVaR95, Sharpe, Sortino.

    Одна выборка наблюдений на все пять чисел: ровно `daily_returns` этого же отчёта. Причина
    пустой выборки (`empty_reason`) попадает в каждое отсутствующее значение: «наблюдений нет» и
    «наблюдение одно» — разные границы формулы.
    """
    if not daily:
        return tuple(
            _scalar(name, None, reason=empty_reason)
            for name in ("volatility_daily", "var95_daily", "cvar95_daily", "sharpe", "sortino")
        )
    deviation = _stdev(daily, ddof=1)
    ordered = sorted(daily)
    enough = len(ordered) >= 2
    threshold = ordered[_var_rank(len(ordered)) - 1] if enough else Decimal(0)
    tail = [value for value in ordered if value <= threshold]
    sharpe: MetricValue
    sortino: MetricValue
    if deviation is None:
        sharpe = _scalar("sharpe", None, reason="SINGLE_OBSERVATION")
    elif deviation == 0:
        sharpe = _scalar("sharpe", None, reason="ZERO_DISPERSION")
    else:
        scale = _root(annual_observations)
        sharpe = (
            _scalar("sharpe", _mean(daily) / deviation * scale)
            if scale is not None
            else _scalar("sharpe", None, reason="FORMULA_UNDEFINED")
        )
    downside = _downside_deviation(daily)
    if downside is None:
        sortino = _scalar("sortino", None, reason="SINGLE_OBSERVATION")
    elif downside == 0:
        sortino = _scalar("sortino", None, reason="ZERO_DOWNSIDE")
    else:
        scale = _root(annual_observations)
        sortino = (
            _scalar("sortino", _mean(daily) / downside * scale)
            if scale is not None
            else _scalar("sortino", None, reason="FORMULA_UNDEFINED")
        )
    return (
        (
            _scalar("volatility_daily", deviation)
            if deviation is not None
            else _scalar("volatility_daily", None, reason="SINGLE_OBSERVATION")
        ),
        (
            _scalar("var95_daily", threshold)
            if enough
            else _scalar("var95_daily", None, reason="SINGLE_OBSERVATION")
        ),
        (
            _scalar("cvar95_daily", _mean(tail))
            if enough and tail
            else _scalar("cvar95_daily", None, reason="SINGLE_OBSERVATION")
        ),
        sharpe,
        sortino,
    )


def _calmar_metric(cagr: MetricValue, depth: Decimal, drawdown_reason: str | None) -> MetricValue:
    if depth == 0:
        return _scalar("calmar", None, reason=drawdown_reason or "ZERO_DRAWDOWN")
    if cagr.value is None:
        return _scalar("calmar", None, reason=cagr.absent_reason or "FORMULA_UNDEFINED")
    try:
        quotient = cagr.value / abs(depth)
    except (InvalidOperation, Overflow):
        return _scalar("calmar", None, reason="FORMULA_UNDEFINED")
    return _scalar("calmar", quotient)


def _cost_share_metric(commissions: Decimal, net_result: Decimal) -> MetricValue:
    """Доля издержек в результате: комиссии делются на модуль результата прогона.

    Знаменатель по модулю — прочтение, названное `ADR-060` п. 5: при отрицательном результате
    знаменатель дал бы отрицательную «долю», которую нельзя прочитать как часть. Прогон с нулевым
    результатом — отсутствие с причиной: доля на ноль неопределима даже при нулевых комиссиях.
    """
    if net_result == 0:
        return _scalar("cost_share_of_result", None, reason="ZERO_NET_RESULT")
    return _scalar("cost_share_of_result", commissions / abs(net_result))


# --- точка входа -------------------------------------------------------------------------


def run_metrics(
    run: BacktestRun,
    candles: Sequence[Candle],
    *,
    initial_equity: Decimal,
    annual_observations: Decimal,
) -> MetricsReport:
    """Посчитать обязательный набор метрик `§11.2` по следу прогона и ряду датасета.

    Значений по умолчанию нет ни у одного параметра, влияющего на числа: начальный капитал даёт все
    доли доходности, `annual_observations` — годовизацию Sharpe и Sortino, и `§11.2` ни того, ни
    другого не называет. Ряд свечей обязан быть **тем же** рядом, на котором исполнялся прогон:
    эквити размечается его закрытиями, а несогласованный ряд отвергается до первого расчёта.

    Отказы (`BacktestInputError`): ряд пуст или не упорядочен, число свечей или интервал ряда не
    равны прогону, момент строки следа не равен моменту свечи, строки фазы обновления позиции/кэша
    нет или она дублируется, итог прогона не равен последней строке следа, денежный поток
    исполнений не равен изменению кэша, принудительное закрытие без строки фазы исполнения, при
    нулевой позиции, чужим объёмом или с необнулённым итогом своего бара (`ADR-063` п. 3), начальный
    капитал и число наблюдений не той формы.

    Результат замкнут: в `scalars` ровно одна запись на каждую метрику `METRIC_NAMES` (в том числе
    отсутствующие значения с причиной), в `series` — ровно ряды `METRIC_SERIES_NAMES`.
    """
    rows = tuple(candles)
    _require_inputs(
        run, rows, initial_equity=initial_equity, annual_observations=annual_observations
    )
    _require_trace_matches_row(run, rows)
    states = _bar_states(run, rows)
    events = _trade_events(run, states)
    _require_cash_identity(events, states, initial_equity)

    monthly_points, monthly_reason = _ratios(
        _period_groups(states, label=_month_label), initial_equity
    )
    daily_points, daily_reason = _ratios(_period_groups(states, label=_day_label), initial_equity)
    daily_values = [point.value for point in daily_points]

    final_equity = states[-1].equity
    net_result = final_equity - initial_equity
    trips, open_cycle_lots = _round_trips(events)
    depth, duration_bars, recovery_days, drawdown_reason = _drawdown(states, initial_equity)
    cagr = _cagr_metric(initial_equity, final_equity, states)
    commissions = sum((event.commission for event in events), Decimal("0"))
    turnover = sum((event.price * event.lots for event in events), Decimal("0"))
    bars_in_position = sum(1 for state in states if state.position_lots != 0)

    scalars: list[MetricValue] = [
        _scalar("return_total", final_equity / initial_equity - Decimal(1)),
        _scalar("net_result", net_result),
        cagr,
        _scalar("drawdown_max_depth", depth),
        _scalar("drawdown_max_duration_bars", Decimal(duration_bars)),
        (
            _scalar("drawdown_max_recovery_days", recovery_days)
            if recovery_days is not None
            else _scalar(
                "drawdown_max_recovery_days",
                None,
                reason=drawdown_reason or "DRAWDOWN_NOT_RECOVERED",
            )
        ),
        *_dispersion_metrics(
            daily_values,
            annual_observations,
            empty_reason=daily_reason or "SINGLE_OBSERVATION",
        ),
        _calmar_metric(cagr, depth, drawdown_reason),
        _scalar("trades_completed", Decimal(len(trips))),
        *_trade_metrics(trips),
        _slippage_metric(run, rows, events),
        _scalar("turnover", turnover),
        _scalar("time_in_position_share", Decimal(bars_in_position) / Decimal(len(states))),
        _scalar("slippage_stress", None, reason="STRESS_VARIANTS_NOT_PROVIDED"),
        _scalar("commissions_total", commissions),
        _cost_share_metric(commissions, net_result),
        _scalar("open_cycle_lots", Decimal(open_cycle_lots)),
    ]

    report = MetricsReport(
        run_uid=run.uid,
        bars=run.bars,
        initial_equity=initial_equity,
        annual_observations=annual_observations,
        formula_version=FORMULA_VERSION,
        scalars=tuple(scalars),
        series=(
            _series(
                "equity_curve",
                [
                    MetricPoint(label=state.bar_ts.isoformat(), value=state.equity)
                    for state in states
                ],
                unit="currency",
            ),
            _series(
                "monthly_returns",
                monthly_points,
                unit="ratio",
                absent_reason=monthly_reason,
            ),
            _series(
                "daily_returns",
                daily_points,
                unit="ratio_per_observation",
                absent_reason=daily_reason,
            ),
        ),
    )
    _require_closed_report(report)
    return report


def _require_closed_report(report: MetricsReport) -> None:
    """Набор замкнут на себе: ни лишней метрики, ни пропущенной, ни дубликата.

    Проверка работает на каждом отчёте, а не только в контракте: иначе «метрика пропала из сборки»
    выглядела бы зелёным прогоном, а карточка прогона (`T-506`) молча недопоказала бы набор ТЗ.
    """
    names = [value.name for value in report.scalars]
    if len(names) != len(set(names)):
        raise BacktestInputError(f"метрика названа в отчёте дважды: {names}")
    if set(names) != set(METRIC_NAMES):
        raise BacktestInputError(
            f"скалярный набор отчёта разошёлся с перечнем формул: "
            f"лишние {sorted(set(names) - set(METRIC_NAMES))}, "
            f"нет {sorted(set(METRIC_NAMES) - set(names))}"
        )
    series_names = [series.name for series in report.series]
    if set(series_names) != set(METRIC_SERIES_NAMES) or len(series_names) != len(set(series_names)):
        raise BacktestInputError(f"ряды отчёта разошлись с перечнем: {series_names}")
    for value in report.scalars:
        if value.formula != METRIC_FORMULAS[value.name]:
            raise BacktestInputError(f"формула метрики {value.name!r} не совпала с реестром модуля")
    for series in report.series:
        if series.formula != METRIC_SERIES_FORMULAS[series.name]:
            raise BacktestInputError(f"формула ряда {series.name!r} не совпала с реестром модуля")


def stress_slice(
    base: MetricsReport,
    *,
    down: MetricsReport,
    up: MetricsReport,
    shift_bps: Decimal,
) -> StressSlice:
    """Обязательный стресс-срез `§11.2`: разности метрик базы и прогонов с проскальзыванием ± шаг.

    Прогоны обязаны относиться к одному инструменту, одному ряду, одному начальному капиталу и одной
    версии формул: иначе «чувствительность к проскальзыванию» считалась бы по разным стратегиям.
    Метрики, отсутствующие в одной из веток, нулём не подменяются — разность отсутствует с причиной.
    """
    if not isinstance(shift_bps, Decimal) or not shift_bps.is_finite() or shift_bps <= 0:
        raise BacktestInputError(
            f"шаг стресс-среза обязан быть положительным Decimal б.п., получено {shift_bps!r}"
        )
    for name, report in (("нижней веткой", down), ("верхней веткой", up)):
        if report.formula_version != base.formula_version:
            raise BacktestInputError(
                f"версия формул {name} ({report.formula_version}) не равна версии базы"
                f" ({base.formula_version}): сравнивать числа разных поколений формул нельзя"
            )
        if report.run_uid != base.run_uid:
            raise BacktestInputError(
                f"инструмент {name} ({report.run_uid!r}) не равен инструменту базы ({base.run_uid!r})"
            )
        if report.bars != base.bars:
            raise BacktestInputError(
                f"число свечей {name} ({report.bars}) не равно числу свечей базы ({base.bars})"
            )
        if report.initial_equity != base.initial_equity:
            raise BacktestInputError(
                f"начальный капитал {name} ({report.initial_equity}) не равен капиталу базы"
                f" ({base.initial_equity})"
            )
    variants: list[StressVariant] = []
    for signed_shift, report in ((-shift_bps, down), (shift_bps, up)):
        sign = "+" if signed_shift > 0 else "-"
        variants.append(
            StressVariant(
                label=f"{sign}{abs(signed_shift)} б.п.",
                shift_bps=signed_shift,
                deltas=_deltas(base, report),
            )
        )
    return StressSlice(
        formula_version=base.formula_version,
        required_shift_bps=STRESS_SHIFT_BASIS_POINTS,
        base=base,
        variants=tuple(variants),
    )


def _deltas(base: MetricsReport, other: MetricsReport) -> tuple[MetricValue, ...]:
    """Разности метрик относительно базы: единица и версия — у каждой записи свои."""
    by_other = {value.name: value for value in other.scalars}
    deltas: list[MetricValue] = []
    for value in base.scalars:
        counterpart = by_other.get(value.name)
        if counterpart is None or counterpart.value is None or value.value is None:
            deltas.append(_scalar(value.name, None, reason="STRESS_METRIC_ABSENT"))
            continue
        deltas.append(_scalar(value.name, value.value - counterpart.value))
    return tuple(deltas)
