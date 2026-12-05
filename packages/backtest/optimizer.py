"""Оптимизатор параметров и walk-forward (`TZ` §11.3, задача `T-505`, срез `R1`, `ADR-061`).

Модуль заводит ровно ту машинерию `§11.3`, которая исполняется оффлайн: сетку параметров и
случайный поиск по значениям, **которые передаёт вызывающий слой**, walk-forward «обучение →
проверка» сдвигом вперёд (не меньше пяти окон), правило устойчивости параметров («результаты в
соседних точках сетки не должны отличаться более чем на 30 %»), обязательный отчёт «что бы
случилось» по трём стресс-периодам и закрытые лимиты бюджета.

Чего здесь нет ни под каким видом:

1. **Второго расчёта показателей.** Прогон исполняет `run_bars` (`engine.py`, `ADR-057`),
   показатели считает `run_metrics` (`metrics.py`, `ADR-060`). Оптимизатор читает из отчёта одно
   значение целевой метрики и никогда его не пересчитывает: иначе «выбранные параметры» и
   «показатели прогона» сошлись бы молча, а не потому, что их дал один и тот же расчёт
   (`ADR-060` п. 9). Имени целевой метрики слой не знает вовсе — его называет вызывающий слой, и
   оно обязано входить в закрытый набор `metrics.METRIC_NAMES`, иначе «лучшая точка» считается по
   числу, которого в отчёте нет.
2. **Носителя значения.** Ни таблицы прогонов, ни таблицы метрик прогона, ни доступа к базе:
   голова Alembic `0008`, слоты `0009`/`0010` забронированы `ADR-051`. Значения осей сетки —
   объекты вызывающего слоя: носителя конфигурации стратегии (`params`, `T-402`) в репозитории
   нет, и оптимизатор его не изобретает.
3. **Правил модели исполнения.** Тариф, доля объёма бара, проскальзывание, условие касания и
   правило гэпа живут у модели (`fill_model.py`, `ADR-059`); порт исполнения вызывается без
   параметров сетки, поэтому **оптимизировать тариф структурно невозможно** — сетка доходит
   только до стратегии.
4. **Часов и памяти.** У слоя нет источника времени (`§13.3` п. 8, тот же приём, что `now_utc`
   параметром у движка): лимит времени прогона проверяется фактом, который подаёт вызывающий слой
   (`require_run_time`, `time_probe`), а отсутствие факта напечатано в отчёте, а не выглядит
   соблюдением. Та же строка `§11.3` называет ограничение памяти, не называя числа: слой память
   не измеряет и число не подставляет (`MEMORY_BUDGET_NOTE`).
5. **Третьего метода поиска.** Строка `§11.3` перечисляет два метода, а третий относит к
   «опционально … решение через ADR»: решения нет, поэтому ни третьего метода, ни его написания в
   слое нет — `SEARCH_METHODS` замкнут двумя.
6. **Воркеров.** Лимит одновременных воркеров (`2` на dev-сервере, `4` на проде) — проверка
   бюджета, а не пул процессов: слой исполняет точки последовательно (`LAYER_CONCURRENCY`) и
   отказывает бюджету, который просит больше разрешённого контуру.
7. **Предупреждений `§11.4`.** Их заводит UI поверх итога прогона (`T-506`), и ни одного кода
   предупреждения `§11.4` в этом пакете нет. Вердикт правила устойчивости называется словом самой
   строки `§11.3` — «параметры считаются переобученными» — и в код предупреждения переводится тем
   срезом (`ADR-061` п. 7).

Числа `§11.3` — закрытые константы слоя, и контракт читает их из текста техзадания в обе стороны
(тот же приём, что `ADR-055` для таблицы `§3.2` и `ADR-056` для окон `§5.2`): правка таблицы ТЗ,
пропажа лимита и «своё» число красят CI одинаково. Отказ бюджета — тип (`OptimizationBudgetError`),
а не молчаливое усечение сетки: `§11.3` требует, чтобы задача падала с объяснением, а не
«доживала как получится».

Разделение отказов то же, что у движка и модели (`ADR-057`, `ADR-059`): «конфигурация поиска
невозможна», «окна ряда не сходятся», «бюджет превышен», «обязательный отчёт не о ком», «поиск не
дал ни одной оценённой точки» — пять разных причин, и вызывающий слой обязан назвать ту, что
случилась.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import Decimal
from itertools import product
from types import MappingProxyType
from typing import Final, Protocol
from uuid import UUID

from packages.backtest.engine import (
    BacktestRun,
    ExecutionPort,
    StrategyPort,
    run_bars,
)
from packages.backtest.metrics import (
    METRIC_NAMES,
    MetricsReport,
    MetricValue,
    run_metrics,
)
from packages.backtest.phases import (
    EVENT_PHASES,
    BacktestSetupError,
)
from packages.indicators import Candle

# --- числа и написания `TZ` §11.3 ---------------------------------------------------------

#: «Walk-forward обязателен: минимум 5 окон "обучение → проверка" сдвигом вперёд».
MIN_WALK_FORWARD_WINDOWS: Final = 5

#: «Правило устойчивости параметров: результаты в соседних точках сетки не должны отличаться
#   более чем на 30 %». Одно число на весь слой: оно же печатается в вердикте каждой точки.
MAX_NEIGHBOUR_DIFFERENCE_PERCENT: Final = 30

#: «Лимиты бюджета: максимум точек сетки на прогон (по умолчанию 200)». Прочтение `ADR-061` п. 6:
#: 200 — потолок, который вызывающий слой вправе уменьшить, но не отменить.
MAX_GRID_POINTS_DEFAULT: Final = 200

#: «максимум одновременных воркеров (2 на dev-сервере, 4 на проде)».
MAX_WORKERS_DEVELOPMENT: Final = 2
MAX_WORKERS_PRODUCTION: Final = 4

#: Обе ячейки той же строки `§11.3`: контур обязан быть назван, потому что числа разные.
CONTOUR_DEVELOPMENT: Final = "development"
CONTOUR_PRODUCTION: Final = "production"
MAX_WORKERS_BY_CONTOUR: Final[MappingProxyType[str, int]] = MappingProxyType(
    {
        CONTOUR_DEVELOPMENT: MAX_WORKERS_DEVELOPMENT,
        CONTOUR_PRODUCTION: MAX_WORKERS_PRODUCTION,
    }
)

#: «ограничение времени прогона (30 минут)».
RUN_TIME_LIMIT_MINUTES: Final = 30

#: «3 исторических стресс-периода … прогоняются автоматически для любой конфигурации,
#   предложенной оптимизатором». Меньше — отказ, а не пропуск отчёта.
MIN_STRESS_PERIODS: Final = 3

#: Перевод доли в проценты. Числом `§11.3` не является и с текстом ТЗ не сверяется.
PERCENT_SCALE: Final = Decimal(100)

#: Точек исполняется по одной: пула процессов у слоя нет, а лимит `§11.3` — проверка бюджета.
LAYER_CONCURRENCY: Final = 1

#: Ограничение памяти из той же строки `§11.3`: числа в ТЗ нет, и слоям измерять память нечем.
MEMORY_BUDGET_NOTE: Final = (
    "`TZ` §11.3 называет ограничение памяти без числа: слой не измеряет память процесса, не"
    " подставляет число и не объявляет лимита — факт и лимит относятся к вызывающему слою"
    " (`ADR-061` п. 6)"
)

#: Методы поиска: имя слоя → дословное написание `§11.3`. Третьего написания в перечне нет:
#: строка ТЗ относит третий метод к опциональным и требует отдельного решения (`ADR-061` п. 9).
SEARCH_METHODS: Final[tuple[str, ...]] = ("grid", "random")
METHOD_TZ_SPELLINGS: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "grid": "сетка",
        "random": "случайный поиск",
    }
)

#: Схема разделения ряда — одна, и она закрыта. Перекрытие окон обучения и проверки не заведено:
#: свеча, попавшая и в обучение, и в проверку, делает слово «out-of-sample» обещанием, а не
#: фактом (`ADR-061` п. 4).
SPLIT_SCHEME_SHIFT_FORWARD: Final = "walk_forward_shift_forward"
SPLIT_SCHEMES: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        SPLIT_SCHEME_SHIFT_FORWARD: (
            "окна «обучение → проверка» сдвигом вперёд (`TZ` §11.3): блок обучения каждого окна"
            " целиком раньше его проверки и не пересекается ни с одним окном проверки"
        ),
    }
)

#: Роли окна: имя слоя → написание строки ТЗ «обучение → проверка». Точка оценивается по
#: `out_of_sample`, потому что «итоговая оценка стратегии — по совокупности out-of-sample окон,
#   а не по in-sample».
ROLE_IN_SAMPLE: Final = "in_sample"
ROLE_OUT_OF_SAMPLE: Final = "out_of_sample"
WINDOW_ROLES: Final[tuple[str, ...]] = (ROLE_IN_SAMPLE, ROLE_OUT_OF_SAMPLE)
ROLE_TZ_SPELLINGS: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        ROLE_IN_SAMPLE: "обучение",
        ROLE_OUT_OF_SAMPLE: "проверка",
    }
)

#: Направление отбора: `§11.3` не называет, какая метрика является целью, — её называет вызывающий
#: слой, но направление обязано быть одним из двух: «лучше» и «хуже» не бывают словом ТЗ.
OBJECTIVE_DIRECTIONS: Final[tuple[str, ...]] = ("maximize", "minimize")

#: Агрегат совокупности out-of-sample. Реализовано одно прочтение — среднее арифметическое
#: значений целевой метрики по окнам проверки; альтернативы (медиана, наихудшее окно,
#: компаундирование доходностей) не заведены и ждут решения заказчика (`ADR-061` п. 5).
AGGREGATION_MEAN_OUT_OF_SAMPLE: Final = "mean_out_of_sample"
WINDOW_AGGREGATIONS: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        AGGREGATION_MEAN_OUT_OF_SAMPLE: (
            "среднее арифметическое значений целевой метрики по всем окнам проверки; если метрика"
            " отсутствует хотя бы в одном окне, агрегата нет (`ADR-060` п. 6: отсутствие не"
            " подменяется нулём и не усредняется по неполному набору окон)"
        ),
    }
)

#: Состояния правила устойчивости. `unmeasured` никогда не бывает зелёным: «не измерено» и
#: «устойчиво» — разные утверждения (тот же приём, что `EXPIRY_UNKNOWN` у `ADR-036` и
#: `ARCHIVE_PARTIAL` у `ADR-034`). Второе состояние названо словом ТЗ «параметры считаются
#: переобученными»: написания кода предупреждения `§11.4` здесь нет намеренно — это код UI (`T-506`),
#: а не вердикт слоя (`ADR-061` п. 7).
STABILITY_STABLE: Final = "stable"
STABILITY_OVERFIT: Final = "overfit"
STABILITY_UNMEASURED: Final = "unmeasured"
STABILITY_STATES: Final[tuple[str, ...]] = (
    STABILITY_STABLE,
    STABILITY_OVERFIT,
    STABILITY_UNMEASURED,
)

#: Причина отсутствия агрегата у точки: хотя бы в одном окне проверки целевая метрика отсутствовала.
SCORE_ABSENT_REASONS: Final[frozenset[str]] = frozenset({"OBJECTIVE_METRIC_ABSENT"})

#: Закрытый перечень причин, по которым правило устойчивости не измерено. Знаменатель — модуль
#: значения базовой точки: при нуле процент не выводится, и это названо причиной, а не пропуск
#: пары (`ADR-060` п. 6).
STABILITY_UNMEASURED_REASONS: Final[frozenset[str]] = frozenset(
    {
        "OBJECTIVE_METRIC_ABSENT",
        "BASE_VALUE_ZERO",
        "SINGLE_POINT_GRID",
        "NEIGHBOURS_NOT_DEFINED_BY_SAMPLE",
    }
)

#: Параметры собственного seeded-ГПСЧ: линейный конгруэнтный, модуль 2^64. Стандартный модуль
#: `random` не используется: воспроизводимость `§13.3` п. 8 не должна зависеть от алгоритма
#: стандартной библиотеки и от версии Python, а новая зависимость — решение заказчика.
_LCG_MULTIPLIER: Final = 6364136223846793005
_LCG_ADDEND: Final = 1442695040888963407
_LCG_MODULUS: Final = 1 << 64

# --- отказы ----------------------------------------------------------------------------


class OptimizationSetupError(BacktestSetupError):
    """Конфигурация поиска невозможна: метод вне перечня, ось пуста, цель вне набора метрик.

    Отказ конфигурации отличается от отказа данных так же, как у движка и модели (`ADR-057`,
    `ADR-059`): «значение вне перечня» и «носителя нет» — это прогон, который не состоялся по
    настройке, а не «ряд такой».
    """


class WalkForwardSplitError(BacktestSetupError):
    """Окна ряда не сходятся: окон меньше пяти, ряд короче блоков, границы вне ряда.

    Отказ обязан называть числа — «окон получилось три» неотличимо от «ряд короткий», а `§11.3`
    требует ровно пяти.
    """


class OptimizationBudgetError(BacktestSetupError):
    """Бюджет превышен: точек больше потолка, время больше лимита, воркеров больше контура.

    `§11.3` требует, чтобы задача падала с объяснением, поэтому усечь сетку или пропустить
    проверку этот класс не позволяет.
    """


class StressPeriodsError(BacktestSetupError):
    """Обязательный отчёт «что бы случилось» не о ком: периодов меньше трёх, метки повторяются,
    ряд периода пуст или прерван.

    Отказ вынесен отдельно, потому что `§11.3` называет отчёт обязательным для **любой**
    конфигурации, предложенной оптимизатором: пропустить его — значит предложить оператору
    параметры без половины доказательства.
    """


class OptimizationRefusalError(BacktestSetupError):
    """Поиск не состоялся по результатам: ни одна точка не оценена либо след не равен окну ряда.

    Пустой ответ вместо отказа означал бы, что оптимизатор «ничего не предложил» молча.
    """


# --- порты и входные формы ---------------------------------------------------------------


class CandidatePorts(Protocol):
    """Что даёт вызывающий слой: стратегию под параметры точки и модель исполнения без параметров.

    Оба порта обязаны возвращать **новый** экземпляр на каждый прогон: и стратегия, и модель
    исполнения (`fill_model.py`) ведут журнал — вызовы модели, граница принудительного закрытия,
    — и повторить бары на одном экземпляре значит исполнить их дважды на одном состоянии.

    `execution_for()` параметров сетки не получает намеренно: значения модели исполнения задаёт
    оператор (`ADR-059` п. 5), и оптимизировать их оптимизатор не вправе.
    """

    def strategy_for(self, params: Mapping[str, object]) -> StrategyPort:
        """Стратегия точки сетки: объекты параметров приходят от вызывающего слоя."""
        ...

    def execution_for(self) -> ExecutionPort:
        """Модель исполнения этого прогона: конфигурацию называет оператор, не сетка."""
        ...


@dataclass(frozen=True, slots=True)
class DatasetFacts:
    """Ряд датасета и входы движка, общие для всех прогонов поиска.

    Срез по окнам делает этот слой, поэтому ряд здесь — полный. `last_trading_bar_ts` — дата
    прекращения торгов из датасета (`T-501`): она применяется только тому окну, которое кончается
    этой свечой (`ADR-059` п. 6), и в отчёте это названо отдельным полем.

    Манифеста датасета (`REQ-backtest-01`) здесь нет: его носитель — половина `T-501`, и
    оптимизатор не делает вид, что сверял хэш ряда.

    `instrument_uid` — идентификатор инструмента прогона. Имя обязательное, а не декоративное:
    `run_bars(uid=…)` принимает именно инструмент, и движок одного инструмента отказывает
    намерениям чужого (`ADR-057` п. 6) — подставить на это место метку прогона нельзя. Метка
    прогона живёт отдельно (`WindowOutcome.run_uid`) и носителем сверки с движком не является.
    """

    rows: tuple[Candle, ...]
    instrument_uid: str
    interval_length: timedelta
    initial_cash: Decimal
    annual_observations: Decimal
    strategy_id: UUID
    last_trading_bar_ts: datetime | None = None

    def __post_init__(self) -> None:
        if not self.rows:
            raise OptimizationSetupError("ряд датасета пуст: окон и прогонов не будет")
        if not self.instrument_uid.strip():
            raise OptimizationSetupError(
                "пустой `instrument_uid`: прогон нельзя соотнести с инструментом, и движок"
                " откажет ему на первой же заявке"
            )
        if self.interval_length <= timedelta(0):
            raise OptimizationSetupError(
                f"длительность интервала обязана быть положительной, получено {self.interval_length}"
            )
        _require_positive_decimal(self.initial_cash, "начальный кэш")
        _require_positive_decimal(self.annual_observations, "`annual_observations`")
        if not isinstance(self.strategy_id, UUID):
            raise OptimizationSetupError(
                f"`strategy_id` обязан быть UUID экземпляра стратегии, получено {self.strategy_id!r}"
            )
        previous = self.rows[0]
        for index, row in enumerate(self.rows[1:], start=1):
            if row.ts <= previous.ts:
                raise OptimizationSetupError(
                    f"ряд датасета не упорядочен по `ts`: свеча {index} ({row.ts}) идёт не позже"
                    f" свечи {index - 1} ({previous.ts}). Геометрия окон и след прогонов "
                    " считаются по порядку ряда, а дубль свечи — дефект загрузки (`TZ` §4.4):"
                    " молча принятый, он удваивает бар в окне"
                )
            previous = row
        if self.last_trading_bar_ts is not None and self.last_trading_bar_ts != self.rows[-1].ts:
            raise OptimizationSetupError(
                "дата прекращения торгов обязана быть последней свечью ряда: движок принимает"
                " границу только на последней свече прогона (`ADR-059` п. 6)"
            )


@dataclass(frozen=True, slots=True)
class GridAxis:
    """Ось сетки: имя параметра и перечисленные значения.

    Значения — объекты вызывающего слоя: слой их не создаёт, не копирует и не разбирает, поэтому
    носителя конфигурации стратегии (`params`, `T-402`) в этом пакете нет. Порядок значений —
    часть воспроизводимости: соседними по сетке считаются соседние по индексу значения.

    Повторяющееся значение отвергается: сетка посчитала бы одну точку дважды, и «число точек»
    перестало бы быть числом различных конфигураций.
    """

    name: str
    values: tuple[object, ...]

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise OptimizationSetupError("именем оси сетки не может быть пустая строка")
        if not self.values:
            raise OptimizationSetupError(f"ось {self.name!r} не содержит ни одного значения")
        for left in range(len(self.values)):
            for right in range(left + 1, len(self.values)):
                if self.values[left] == self.values[right]:
                    raise OptimizationSetupError(
                        f"ось {self.name!r}: значение на позиции {right} совпадает со значением"
                        f" на позиции {left} — сетка посчитала бы одну точку дважды"
                    )


@dataclass(frozen=True, slots=True)
class GridPoint:
    """Точка сетки: параметры и координаты (позиция значения на каждой оси).

    Координаты держатся рядом с параметрами, потому что правило устойчивости говорит о **соседних
    точках сетки**, а «сосед» — это сосед по индексу оси, а не «объект, похожий по значению».
    """

    params: Mapping[str, object]
    coordinates: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class ObjectiveSpec:
    """Цель поиска: метрика из закрытого набора `§11.2`, направление и агрегат окон.

    Саму метрику слой не выбирает: `§11.3` говорит «результаты», не называя, какие именно, — это
    относится к вызывающему слою и к карточке прогона (`T-506`). Но принята только метрика из
    закрытого набора показателей, иначе «лучшая точка» считается по числу, которого в отчёте нет.
    """

    metric: str
    direction: str
    aggregation: str = AGGREGATION_MEAN_OUT_OF_SAMPLE

    def __post_init__(self) -> None:
        if self.metric not in METRIC_NAMES:
            raise OptimizationSetupError(
                f"целевая метрика {self.metric!r} вне закрытого набора показателей `§11.2`"
                f" ({len(METRIC_NAMES)} имён, `packages/backtest/metrics.py`)"
            )
        if self.direction not in OBJECTIVE_DIRECTIONS:
            raise OptimizationSetupError(
                f"направление {self.direction!r} вне перечня {OBJECTIVE_DIRECTIONS}"
            )
        if self.aggregation not in WINDOW_AGGREGATIONS:
            raise OptimizationSetupError(
                f"агрегат окон {self.aggregation!r} не реализован: есть только"
                f" {sorted(WINDOW_AGGREGATIONS)} (`ADR-061` п. 5)"
            )


@dataclass(frozen=True, slots=True)
class SearchBudget:
    """Бюджет поиска: контур, потолок точек, лимит времени и лимит воркеров.

    Значения по умолчанию взяты из `§11.3` и только оттуда: 200 — «по умолчанию 200» той строки
    ТЗ, 30 минут — «ограничение времени прогона». Контур обязан быть назван: `2` и `4` воркера —
    два разных числа ТЗ, и выбрать одно за оператора слой не вправе.
    """

    contour: str
    max_grid_points: int = MAX_GRID_POINTS_DEFAULT
    time_limit_minutes: Decimal = Decimal(RUN_TIME_LIMIT_MINUTES)
    max_workers: int | None = None

    def __post_init__(self) -> None:
        if self.contour not in MAX_WORKERS_BY_CONTOUR:
            raise OptimizationSetupError(
                f"контур {self.contour!r} вне перечня {sorted(MAX_WORKERS_BY_CONTOUR)}:"
                " `§11.3` различает dev-сервер и прод"
            )
        _require_positive_int(self.max_grid_points, "потолок точек сетки")
        if self.max_grid_points > MAX_GRID_POINTS_DEFAULT:
            raise OptimizationBudgetError(
                f"потолок точек сетки {self.max_grid_points} выше числа `§11.3`"
                f" ({MAX_GRID_POINTS_DEFAULT}): лимит читается как потолок, который можно"
                " уменьшить, но не отменить (`ADR-061` п. 6)"
            )
        if (
            not isinstance(self.time_limit_minutes, Decimal)
            or not self.time_limit_minutes.is_finite()
        ):
            raise OptimizationSetupError(
                f"лимит времени обязан быть конечным Decimal минут, получено"
                f" {self.time_limit_minutes!r}"
            )
        if self.time_limit_minutes <= Decimal(0):
            raise OptimizationSetupError("лимит времени прогона обязан быть положительным")
        if self.time_limit_minutes > Decimal(RUN_TIME_LIMIT_MINUTES):
            raise OptimizationBudgetError(
                f"лимит времени {self.time_limit_minutes} мин больше числа `§11.3`"
                f" ({RUN_TIME_LIMIT_MINUTES})"
            )
        if self.max_workers is not None:
            _require_positive_int(self.max_workers, "лимит воркеров")
            if self.max_workers > self.workers_limit:
                raise OptimizationBudgetError(
                    f"лимит воркеров {self.max_workers} больше разрешённого контуру"
                    f" {self.contour!r} ({self.workers_limit} по `§11.3`)"
                )

    @property
    def workers_limit(self) -> int:
        """Что разрешено контуру: `2` на dev-сервере, `4` на проде (`§11.3`)."""
        return MAX_WORKERS_BY_CONTOUR[self.contour]


@dataclass(frozen=True, slots=True)
class WalkForwardWindow:
    """Одно окно ряда: половина обучения и половина проверки, индексы полуоткрытые.

    `train_stop == test_start`: половина проверки начинается сразу за половиной обучения, поэтому
    «сдвиг вперёд» читается по числам, а не по описанию.
    """

    index: int
    train_start: int
    train_stop: int
    test_start: int
    test_stop: int


@dataclass(frozen=True, slots=True)
class WalkForwardSplit:
    """Разделение ряда: список окон, схема, размеры блоков и незакрытый хвост ряда.

    Незакрытый хвост — число, а не молчание: «ряд короче, чем нужно для пяти окон» и «ряд длиннее,
    лишние свечи не участвовали» — два разных утверждения об одном прогоне.
    """

    row_count: int
    scheme: str
    train_bars: int
    test_bars: int
    uncovered_trailing_bars: int
    windows: tuple[WalkForwardWindow, ...]

    def __post_init__(self) -> None:
        if self.scheme not in SPLIT_SCHEMES:
            raise WalkForwardSplitError(
                f"схема разделения {self.scheme!r} вне перечня {sorted(SPLIT_SCHEMES)}"
            )
        if len(self.windows) < MIN_WALK_FORWARD_WINDOWS:
            raise WalkForwardSplitError(
                f"окнов {len(self.windows)}, а `§11.3` требует не меньше {MIN_WALK_FORWARD_WINDOWS}"
            )
        expected = 0
        for window in self.windows:
            if window.train_stop != window.test_start:
                raise WalkForwardSplitError(
                    f"окно {window.index}: половина проверки начинается не сразу за обучением"
                )
            if window.test_stop - window.test_start != self.test_bars:
                raise WalkForwardSplitError(
                    f"окно {window.index}: половина проверки не равна {self.test_bars} свечей"
                )
            if window.train_start != expected:
                raise WalkForwardSplitError(
                    f"окно {window.index}: обучение начинается с {window.train_start}, а сдвиг"
                    f" вперёд требует {expected} — окна перекрываются или стоят с разрывом"
                )
            if window.test_stop > self.row_count:
                raise WalkForwardSplitError(
                    f"окно {window.index}: конец проверки {window.test_stop} за пределами ряда"
                    f" ({self.row_count} свечей)"
                )
            expected = window.test_stop
        covered = (self.train_bars + self.test_bars) * len(self.windows)
        if covered + self.uncovered_trailing_bars != self.row_count:
            raise WalkForwardSplitError(
                f"покрыто {covered} свечей ({len(self.windows)} окон по"
                f" {self.train_bars}+{self.test_bars}) и названо"
                f" {self.uncovered_trailing_bars} незакрытых, а"
                f" в ряду {self.row_count}"
            )


@dataclass(frozen=True, slots=True)
class StressPeriod:
    """Один исторический стресс-период, выбранный администратором (`§11.3`).

    Носителя этого выбора в репозитории нет: таблицы администраторских периодов не заводилось
    (слот `0009` забронирован `ADR-051`), поэтому период приходит значением от вызывающего слоя,
    а слой обязан назвать не меньше трёх. Границы полуоткрытые: `[since, until)`.
    """

    label: str
    since: datetime
    until: datetime

    def __post_init__(self) -> None:
        if not self.label.strip():
            raise StressPeriodsError("стресс-период без метки нельзя назвать в отчёте")
        if self.since.tzinfo is None or self.until.tzinfo is None:
            raise StressPeriodsError(
                f"стресс-период {self.label!r}: наивное время отключает сверку часов (`ADR-012`)"
            )
        if self.since >= self.until:
            raise StressPeriodsError(
                f"стресс-период {self.label!r}: начало {self.since} не раньше конца {self.until}"
            )


# --- разделение ряда --------------------------------------------------------------------


def walk_forward_split(
    row_count: int,
    *,
    windows: int,
    train_bars: int,
    test_bars: int,
    scheme: str = SPLIT_SCHEME_SHIFT_FORWARD,
) -> WalkForwardSplit:
    """Разбить ряд на окна «обучение → проверка» сдвигом вперёд (`§11.3`).

    Схема одна и она закрыта: блок обучения каждого окна целиком раньше его проверки, окна идут
    подряд, и ни одна свеча ряда не попадает и в обучение, и в проверку. У каждого окна свой блок
    обучения, поэтому ряд покрывается числом `окон × (обучение + проверка)`, а оставшийся хвост
    ряда называется отдельным числом. Перекрытие (anchored или rolling, где обучение следующего
    окна накрывает проверку предыдущего) не заведено: оно делает «оценку вне выборки» утверждением о
    частично знакомом ряде, и `test_walkforward_split_integrity` перестала бы что-либо проверять
    (`ADR-061` п. 4).

    Отказ (`WalkForwardSplitError`) — а не укороченный список окон: `§11.3` требует не меньше пяти
    окон, и «получилось три» обязан быть назван числом нужного и имеющегося.
    """
    if scheme not in SPLIT_SCHEMES:
        raise WalkForwardSplitError(
            f"схема разделения {scheme!r} вне перечня {sorted(SPLIT_SCHEMES)}"
        )
    _require_non_negative_int(row_count, "число свечей ряда")
    _require_positive_int(windows, "число окон")
    _require_positive_int(train_bars, "длина блока обучения")
    _require_positive_int(test_bars, "длина блока проверки")
    if windows < MIN_WALK_FORWARD_WINDOWS:
        raise WalkForwardSplitError(
            f"окон запрошено {windows}, а `§11.3` требует не меньше {MIN_WALK_FORWARD_WINDOWS}"
        )
    required = windows * (train_bars + test_bars)
    if required > row_count:
        raise WalkForwardSplitError(
            f"ряду из {row_count} свечей нужно {required} ({windows} окон по {train_bars}+{test_bars}:"
            " у каждого окна свой блок обучения, блоки идут подряд): набор не влазится,"
            " укорачивать число окон слой не вправе"
        )
    blocks = tuple(
        WalkForwardWindow(
            index=index,
            train_start=index * (train_bars + test_bars),
            train_stop=index * (train_bars + test_bars) + train_bars,
            test_start=index * (train_bars + test_bars) + train_bars,
            test_stop=index * (train_bars + test_bars) + train_bars + test_bars,
        )
        for index in range(windows)
    )
    return WalkForwardSplit(
        row_count=row_count,
        scheme=scheme,
        train_bars=train_bars,
        test_bars=test_bars,
        uncovered_trailing_bars=row_count - required,
        windows=blocks,
    )


def window_slice(dataset: DatasetFacts, window: WalkForwardWindow, role: str) -> tuple[Candle, ...]:
    """Ряд одного окна: половина обучения или половина проверки.

    Срез берётся по индексам разделения, поэтому «ряд окна» — то же множество свечей, что
    напечатано в `WalkForwardWindow`, и отсечку проверяет след прогона (`_require_window_trace`).
    """
    if role not in WINDOW_ROLES:
        raise OptimizationSetupError(
            f"роль окна {role!r} вне перечня {WINDOW_ROLES} (написания ТЗ: "
            f"{sorted(ROLE_TZ_SPELLINGS.values())})"
        )
    start, stop = (
        (window.train_start, window.train_stop)
        if role == ROLE_IN_SAMPLE
        else (window.test_start, window.test_stop)
    )
    return dataset.rows[start:stop]


# --- набор точек: сетка и случайный поиск ------------------------------------------------


def grid_points(axes: Sequence[GridAxis]) -> tuple[GridPoint, ...]:
    """Декарто произведение осей: последняя ось меняется быстрее всех.

    Порядок точек детерминирован составом осей и порядком значений на осях, поэтому повторный
    поиск даёт ту же последовательность точек и те же номера прогонов (`§13.3` п. 8).
    """
    if not axes:
        raise OptimizationSetupError("сетка без осей: точек нет, и предлагать нечего")
    names = [axis.name for axis in axes]
    duplicates = sorted({name for name in names if names.count(name) > 1})
    if duplicates:
        raise OptimizationSetupError(
            f"имена осей повторяются: {duplicates} — параметры точки нельзя было бы прочитать"
        )
    axes_tuple = tuple(axes)
    points: list[GridPoint] = []
    for coordinates in product(*(range(len(axis.values)) for axis in axes_tuple)):
        points.append(
            GridPoint(
                params=MappingProxyType(
                    {
                        axis.name: axis.values[position]
                        for axis, position in zip(axes_tuple, coordinates, strict=True)
                    }
                ),
                coordinates=coordinates,
            )
        )
    return tuple(points)


def random_points(axes: Sequence[GridAxis], *, count: int, seed: int) -> tuple[GridPoint, ...]:
    """Случайная выборка точек сетки без повторов на собственном seeded-ГПСЧ слоя.

    Семя обязательно и обязано быть названо: выборка без семени невоспроизводима, а `§13.3` п. 8
    требует, чтобы повторный прогон дал тот же результат. Порядок выдачи — часть результата: он
    задаётся семенем, а не обходом словаря.

    Выборка без повторов, а не «с возвратом»: одна и та же точка дважды означала бы два одинаковых
    прогона в бюджете и фантомное «число точек».
    """
    _require_positive_int(count, "число точек выборки")
    if isinstance(seed, bool) or not isinstance(seed, int) or seed < 0:
        raise OptimizationSetupError(
            f"`seed` обязан быть целым неотрицательным числом, получено {seed!r}"
        )
    points = grid_points(axes)
    if count > len(points):
        raise OptimizationBudgetError(
            f"выборка из {count} точек больше сетки ({len(points)} точек): усекать выборку `§11.3`"
            " не разрешает"
        )
    remaining = list(range(len(points)))
    state = (seed + _LCG_ADDEND) % _LCG_MODULUS
    chosen: list[int] = []
    for _ in range(count):
        state, pick = _lcg_below(state, len(remaining))
        chosen.append(remaining.pop(pick))
    return tuple(points[index] for index in chosen)


def _lcg_below(state: int, bound: int) -> tuple[int, int]:
    """Следующее состояние ГПСЧ и число в диапазоне `[0, bound)` (остаток от модуля)."""
    state = (_LCG_MULTIPLIER * state + _LCG_ADDEND) % _LCG_MODULUS
    return state, state % bound


def neighbour_indices(points: Sequence[GridPoint]) -> MappingProxyType[int, tuple[int, ...]]:
    """Индексы соседних точек: различаются ровно одной координатой и ровно на один шаг.

    `§11.3` говорит «соседние точки сетки» — это сосед по индексу оси. «Похожие значения» соседом
    не считаются: шаг задаёт порядок значений оси, а не близость объектов.
    """
    by_coordinates = {point.coordinates: index for index, point in enumerate(points)}
    if len(by_coordinates) != len(points):
        raise OptimizationSetupError("две точки сетки совпали координатами")
    result: dict[int, tuple[int, ...]] = {}
    for index, point in enumerate(points):
        neighbours: list[int] = []
        for axis, coordinate in enumerate(point.coordinates):
            for delta in (-1, 1):
                if coordinate + delta < 0:
                    continue
                moved = list(point.coordinates)
                moved[axis] = coordinate + delta
                found = by_coordinates.get(tuple(moved))
                if found is not None:
                    neighbours.append(found)
        result[index] = tuple(neighbours)
    return MappingProxyType(result)


# --- форма ответа -----------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class WindowOutcome:
    """Один прогон одного окна: идентичность прогона, его границы и значение цели.

    Пара «момент первой и последней свечи плюс число баров» печатается рядом со следом прогона:
    отсечка окна проверяема следом, а не доверием к разрезу (`_require_window_trace`).
    `boundary_applied` говорит, применена ли в этом прогоне граница прекращения торгов: она
    законна только на окне, кончающемся этой свечой (`ADR-059` п. 6).
    """

    window_index: int
    role: str
    run_uid: str
    bars: int
    first_bar_ts: datetime
    last_bar_ts: datetime
    boundary_applied: bool
    objective: MetricValue


@dataclass(frozen=True, slots=True)
class StabilityOutcome:
    """Вердикт правила устойчивости для одной точки: состояние, отклонение и причины.

    `max_difference_percent` — наибольшее из измеренных отклонений соседних точек относительно
    базовой. Если хотя бы одна пара не измерена, состояние обязано быть `unmeasured`, а не
    «отклонений нет» (приём `ADR-034`/`ADR-036`: неоконченный замер не бывает зелёным).
    """

    state: str
    limit_percent: Decimal
    max_difference_percent: Decimal | None
    neighbours: tuple[int, ...]
    reasons: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class PointOutcome:
    """Точка сетки: прогоны всех окон, агрегат по проверке, вердикт устойчивости.

    Значения in-sample держатся рядом с out-of-sample, потому что `§11.4` требует в карточке
    прогона «метрики in-sample vs out-of-sample»; оценивается точка по `score`, то есть по
    совокупности окон проверки (`§11.3`).
    """

    point_index: int
    point: GridPoint
    windows: tuple[WindowOutcome, ...]
    score: Decimal | None
    score_absent_reason: str | None
    window_absent_reasons: tuple[str, ...]
    stability: StabilityOutcome

    def __post_init__(self) -> None:
        if self.stability.state not in STABILITY_STATES:
            raise OptimizationSetupError(
                f"точка {self.point_index}: состояние {self.stability.state!r} вне перечня"
                f" {STABILITY_STATES}"
            )
        if (
            self.stability.neighbours
            and self.stability.state == STABILITY_UNMEASURED
            and not self.stability.reasons
        ):
            raise OptimizationSetupError(
                f"точка {self.point_index}: состояние «не измерено» без причины"
            )
        for reason in self.stability.reasons:
            if reason not in STABILITY_UNMEASURED_REASONS:
                raise OptimizationSetupError(
                    f"точка {self.point_index}: причина {reason!r} вне закрытого перечня"
                    f" {sorted(STABILITY_UNMEASURED_REASONS)}"
                )
        if (
            self.stability.state == STABILITY_STABLE
            and self.stability.max_difference_percent is None
        ):
            raise OptimizationSetupError(
                f"точка {self.point_index}: устойчивое состояние без измеренного отклонения"
            )


@dataclass(frozen=True, slots=True)
class StressPeriodOutcome:
    """Стресс-период для предложенной конфигурации: ряд периода, прогон и полный отчёт метрик.

    Полный `MetricsReport` держится только у стресс-прогонов: их не меньше `MIN_STRESS_PERIODS` по
    требованию `§11.3`, и именно этот отчёт («что бы случилось») обязан быть у предложенной
    конфигурации. Отчёты окон поиска не сохраняются: их число ограничено только бюджетом, а
    носителя прогонов в этом срезе нет (`ADR-060` п. 2).
    """

    label: str
    since: datetime
    until: datetime
    run_uid: str
    bars: int
    boundary_applied: bool
    objective: MetricValue
    report: MetricsReport


@dataclass(frozen=True, slots=True)
class _Aggregate:
    """Агрегат точки по окнам проверки: значение, причина отсутствия, причины по окнам."""

    score: Decimal | None
    absent_reason: str | None
    window_reasons: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class SearchReport:
    """Итог поиска: набор точек, предложенная конфигурация, вердикты устойчивости и стресс-отчёт.

    Бюджет, семя и лимит времени повторяются в отчёте: без них «выбранная точка» неотличима от
    точки, полученной другим поиском, а `§11.3` требует, чтобы превышение бюджета было видно.
    `run_time_measured` — честное «факт времени не передавался», а не «лимит соблюдён».
    """

    search_id: str
    instrument_uid: str
    method: str
    budget: SearchBudget
    seed: int | None
    split: WalkForwardSplit
    objective: ObjectiveSpec
    grid_points_total: int
    points_evaluated: int
    fixed_axes: tuple[str, ...]
    outcomes: tuple[PointOutcome, ...]
    proposal: PointOutcome
    stress_periods: tuple[StressPeriodOutcome, ...]
    run_time_measured: bool
    time_limit_minutes: Decimal
    workers_used: int = LAYER_CONCURRENCY

    def __post_init__(self) -> None:
        if self.method not in SEARCH_METHODS:
            raise OptimizationSetupError(
                f"метод {self.method!r} вне перечня {SEARCH_METHODS} (написания ТЗ:"
                f" {sorted(METHOD_TZ_SPELLINGS.values())})"
            )
        if not self.outcomes:
            raise OptimizationRefusalError("отчёт без точек: поиска не было")
        if self.points_evaluated != len(self.outcomes):
            raise OptimizationSetupError(
                f"оценено {len(self.outcomes)} точек, а в отчёте числится {self.points_evaluated}"
            )
        if self.proposal not in self.outcomes:
            raise OptimizationSetupError("предложенная точка вне набора оценённых точек")
        if (self.method == "random") != (self.seed is not None):
            raise OptimizationSetupError(
                "семя обязано быть названо у случайного поиска и отсутствовать у сетки: иначе"
                " воспроизводимость `§13.3` п. 8 нечем подтвердить"
            )
        if len(self.stress_periods) < MIN_STRESS_PERIODS:
            raise StressPeriodsError(
                f"стресс-периодов {len(self.stress_periods)}, а `§11.3` требует не меньше"
                f" {MIN_STRESS_PERIODS}"
            )
        uids = [item.run_uid for outcome in self.outcomes for item in outcome.windows]
        uids += [item.run_uid for item in self.stress_periods]
        if len(set(uids)) != len(uids):
            raise OptimizationSetupError("прогоны отчёта получили одинаковые `uid`")
        expected_windows = 2 * len(self.split.windows)
        expected_roles = [role for _ in self.split.windows for role in WINDOW_ROLES]
        for outcome in self.outcomes:
            if len(outcome.windows) != expected_windows:
                raise OptimizationSetupError(
                    f"точка {outcome.point_index}: прогонов {len(outcome.windows)}, ожидавшихся"
                    f" {expected_windows} (по два на каждое окно ряда)"
                )
            if [item.role for item in outcome.windows] != expected_roles:
                raise OptimizationSetupError(
                    f"точка {outcome.point_index}: порядок ролей окон разошёлся с разделением"
                )
            if (outcome.score is None) != (outcome.score_absent_reason is not None):
                raise OptimizationSetupError(
                    f"точка {outcome.point_index}: отсутствие агрегата не названо причиной"
                )
            if outcome.score_absent_reason is not None:
                if outcome.score_absent_reason not in SCORE_ABSENT_REASONS:
                    raise OptimizationSetupError(
                        f"точка {outcome.point_index}: причина отсутствия агрегата вне перечня"
                        f" {sorted(SCORE_ABSENT_REASONS)}"
                    )
                if not outcome.window_absent_reasons:
                    raise OptimizationSetupError(
                        f"точка {outcome.point_index}: причина отсутствия метрики в окне не названа"
                    )
        if self.workers_used > self.budget.workers_limit:
            raise OptimizationBudgetError(
                f"использовано воркеров {self.workers_used}, а контуру {self.budget.contour!r}"
                f" разрешено {self.budget.workers_limit} (`§11.3`)"
            )
        if self.time_limit_minutes > Decimal(RUN_TIME_LIMIT_MINUTES):
            raise OptimizationBudgetError(
                f"лимит времени в отчёте {self.time_limit_minutes} больше числа `§11.3`"
                f" ({RUN_TIME_LIMIT_MINUTES})"
            )


def stability_summary(report: SearchReport) -> MappingProxyType[str, int]:
    """Счётчик состояний устойчивости по точкам отчёта — для карточки прогона (`T-506`).

    Ключи — ровно `STABILITY_STATES`: «не измерено» обязано быть в счётчике, иначе частичный замер
    выглядел бы набором устойчивых параметров.
    """
    counts = {state: 0 for state in STABILITY_STATES}
    for outcome in report.outcomes:
        if outcome.stability.state not in counts:
            raise OptimizationSetupError(
                f"состояние {outcome.stability.state!r} вне перечня {STABILITY_STATES}"
            )
        counts[outcome.stability.state] += 1
    return MappingProxyType(counts)


def require_run_time(elapsed_minutes: Decimal, *, limit_minutes: Decimal) -> None:
    """Проверка лимита времени прогона по факту вызывающего слоя (`§11.3`).

    У слоя часов нет (`§13.3` п. 8), поэтому факт подаёт тот, кто запускает процессы: измерять
    время самим слоем означало бы завести второй носитель часов. Превышение —
    `OptimizationBudgetError` с числами, а не «доживаем как получится».
    """
    if not isinstance(elapsed_minutes, Decimal) or not elapsed_minutes.is_finite():
        raise OptimizationSetupError(
            f"факт времени обязан быть конечным Decimal минут, получено {elapsed_minutes!r}"
        )
    if elapsed_minutes < Decimal(0):
        raise OptimizationSetupError("факт времени не может быть отрицательным")
    if not isinstance(limit_minutes, Decimal) or not limit_minutes.is_finite():
        raise OptimizationSetupError(
            f"лимит обязан быть конечным Decimal минут, получено {limit_minutes!r}"
        )
    if elapsed_minutes > limit_minutes:
        raise OptimizationBudgetError(
            f"прогон шёл {elapsed_minutes} мин, лимит `§11.3` — {limit_minutes} мин"
        )


# --- поиск ------------------------------------------------------------------------------


def walk_forward_search(
    ports: CandidatePorts,
    dataset: DatasetFacts,
    *,
    search_id: str,
    axes: Sequence[GridAxis],
    split: WalkForwardSplit,
    objective: ObjectiveSpec,
    budget: SearchBudget,
    method: str,
    sample_count: int | None,
    seed: int | None,
    periods: Sequence[StressPeriod],
    time_probe: Callable[[], Decimal] | None = None,
) -> SearchReport:
    """Сетка или случайный поиск по окнам walk-forward: правило устойчивости и стресс-отчёт.

    Порядок работы слоя: собрать точки → проверить бюджет → для каждой точки прогнать все окна
    (обучение и проверку) **эталонным** `run_bars` и **эталонным** `run_metrics` → агрегировать
    значения цели по окнам проверки → выбрать предложенную точку → посчитать правило устойчивости
    по соседним точкам сетки → прогнать предложенную точку по каждому стресс-периоду.

    Значение по умолчанию у входов одно: `time_probe` (факт времени: у слоя часов нет, и отсутствие
    факта напечатано в отчёте отдельным полем). Всё, что влияет на числа, обязан назвать
    вызывающий слой.

    Отказы: `OptimizationSetupError` — метод, оси, цель, семя, порты;
    `OptimizationBudgetError` — потолок точек, потолок сетки, размер выборки;
    `StressPeriodsError` — периодов меньше трёх, пустой или прерванный ряд периода, повторяющиеся
    метки; `OptimizationRefusalError` — ни одна точка не оценена, след прогона не равен окну ряда.

    Прогон окна исполняется на **новом** экземпляре стратегии и модели: повторить бары на одном
    состоянии означало бы удвоить журнал модели и книги позиции.
    """
    if not search_id.strip():
        raise OptimizationSetupError(
            "пустой `search_id`: прогоны поиска нельзя соотнести с самим поиском"
        )
    if method not in SEARCH_METHODS:
        raise OptimizationSetupError(
            f"метод {method!r} вне перечня {SEARCH_METHODS} (написания `§11.3`:"
            f" {sorted(METHOD_TZ_SPELLINGS.values())})"
        )
    if split.row_count != len(dataset.rows):
        raise WalkForwardSplitError(
            f"разделение построено на ряду из {split.row_count} свечей, а датасет содержит"
            f" {len(dataset.rows)}"
        )
    _require_periods(periods)

    all_points = grid_points(axes)
    if method == "grid":
        if sample_count is not None or seed is not None:
            raise OptimizationSetupError(
                "сетка не выбирает подмножество и не имеет семени: `sample_count` и `seed` законны"
                " только у случайного поиска"
            )
        points: Sequence[GridPoint] = all_points
    else:
        if sample_count is None or seed is None:
            raise OptimizationSetupError(
                "случайный поиск обязан назвать и `sample_count`, и `seed`: выборка без семени"
                " невоспроизводима (`§13.3` п. 8)"
            )
        points = random_points(axes, count=sample_count, seed=seed)
    if len(points) > budget.max_grid_points:
        raise OptimizationBudgetError(
            f"точек {len(points)}, потолок бюджета {budget.max_grid_points}, потолок `§11.3`"
            f" {MAX_GRID_POINTS_DEFAULT}: усекать сетку слой не вправе"
        )

    scored: list[tuple[GridPoint, tuple[WindowOutcome, ...], _Aggregate]] = []
    for index, point in enumerate(points):
        windows = _run_point_windows(
            ports,
            dataset,
            point,
            split=split,
            objective=objective,
            search_id=search_id,
            point_index=index,
            budget=budget,
            time_probe=time_probe,
        )
        scored.append((point, windows, _aggregate(windows, objective=objective)))

    scores = {index: item[2] for index, item in enumerate(scored)}
    winners = [index for index, item in scores.items() if item.score is not None]
    if not winners:
        raise OptimizationRefusalError(
            f"ни одна из {len(scored)} точек не получила значения цели {objective.metric!r} по всем"
            " окнам проверки: выбрать нечего, а пустой ответ вместо отказа `§11.3` не разрешает"
        )
    neighbours = neighbour_indices(points)
    outcomes: list[PointOutcome] = []
    for index, (point, windows, aggregate) in enumerate(scored):
        outcomes.append(
            PointOutcome(
                point_index=index,
                point=point,
                windows=windows,
                score=aggregate.score,
                score_absent_reason=aggregate.absent_reason,
                window_absent_reasons=aggregate.window_reasons,
                stability=_stability(
                    index,
                    scores=scores,
                    neighbours=neighbours,
                    method=method,
                ),
            )
        )
    proposal = _pick(winners, scores=scores, maximize=(objective.direction == "maximize"))

    stress = tuple(
        _run_stress_period(
            ports,
            dataset,
            scored[proposal][0],
            period,
            objective=objective,
            search_id=search_id,
        )
        for period in periods
    )

    return SearchReport(
        search_id=search_id,
        instrument_uid=dataset.instrument_uid,
        method=method,
        budget=budget,
        seed=seed,
        split=split,
        objective=objective,
        grid_points_total=len(all_points),
        points_evaluated=len(outcomes),
        fixed_axes=tuple(axis.name for axis in axes if len(axis.values) == 1),
        outcomes=tuple(outcomes),
        proposal=outcomes[proposal],
        stress_periods=stress,
        run_time_measured=time_probe is not None,
        time_limit_minutes=budget.time_limit_minutes,
    )


def _aggregate(windows: Sequence[WindowOutcome], *, objective: ObjectiveSpec) -> _Aggregate:
    """Агрегат по совокупности окон проверки (`§11.3`: оценка — не по in-sample).

    Отсутствие метрики хотя бы в одном окне — отсутствие агрегата, а не пропуск окна: усреднение
    по неполному набору выглядело бы оценкой, построенной на части ряда (`ADR-060` п. 6).
    """
    checked = [item for item in windows if item.role == ROLE_OUT_OF_SAMPLE]
    values = [item.objective.value for item in checked if item.objective.value is not None]
    absent = [item for item in checked if item.objective.value is None]
    if absent:
        return _Aggregate(
            score=None,
            absent_reason="OBJECTIVE_METRIC_ABSENT",
            window_reasons=tuple(item.objective.absent_reason or "" for item in absent),
        )
    if objective.aggregation == AGGREGATION_MEAN_OUT_OF_SAMPLE:
        return _Aggregate(
            score=sum(values, Decimal(0)) / Decimal(len(values)),
            absent_reason=None,
            window_reasons=(),
        )
    raise OptimizationSetupError(
        f"агрегат {objective.aggregation!r} не реализован: есть только {sorted(WINDOW_AGGREGATIONS)}"
    )


def _pick(winners: Sequence[int], *, scores: Mapping[int, _Aggregate], maximize: bool) -> int:
    """Индекс предложенной точки: первое лучшее значение, то есть при равенстве — ранняя точка.

    Направление задаёт вызывающий слой (`ObjectiveSpec.direction`), но порядок при равенстве
    обязан быть детерминированным: `§13.3` п. 8 требует того же результата при повторе.
    """
    best = winners[0]
    for index in winners[1:]:
        current = scores[index].score or Decimal(0)
        champion = scores[best].score or Decimal(0)
        if (current > champion) if maximize else (current < champion):
            best = index
    return best


def _stability(
    index: int,
    *,
    scores: Mapping[int, _Aggregate],
    neighbours: Mapping[int, tuple[int, ...]],
    method: str,
) -> StabilityOutcome:
    """Правило устойчивости `§11.3`: отклонение соседних точек сетки не больше 30 %.

    Знаменатель — модуль значения базовой точки: при нуле процент не выводится, и это названо
    причиной, а не пропуск пары. Если хотя бы одну пару измерить не удалось, состояние —
    `unmeasured`: «не измерено» не имеет права выглядеть устойчивостью.

    У случайного поиска соседства нет: выборка не покрывает сетку, и «соседние точки сетки» для
    неё не определены (`ADR-061` п. 5).
    """
    limit = Decimal(MAX_NEIGHBOUR_DIFFERENCE_PERCENT)
    if method == "random":
        return StabilityOutcome(
            state=STABILITY_UNMEASURED,
            limit_percent=limit,
            max_difference_percent=None,
            neighbours=(),
            reasons=("NEIGHBOURS_NOT_DEFINED_BY_SAMPLE",),
        )
    adjacent = neighbours.get(index, ())
    base = scores[index].score
    measured: list[Decimal] = []
    reasons: list[str] = []
    for other in adjacent:
        neighbour = scores[other].score
        if base is None or neighbour is None:
            if "OBJECTIVE_METRIC_ABSENT" not in reasons:
                reasons.append("OBJECTIVE_METRIC_ABSENT")
            continue
        if base == Decimal(0):
            if "BASE_VALUE_ZERO" not in reasons:
                reasons.append("BASE_VALUE_ZERO")
            continue
        measured.append(abs(neighbour - base) / abs(base) * PERCENT_SCALE)
    if not adjacent:
        reasons.append("SINGLE_POINT_GRID")
    if any(item > limit for item in measured):
        state = STABILITY_OVERFIT
    elif measured and not reasons:
        state = STABILITY_STABLE
    else:
        state = STABILITY_UNMEASURED
    return StabilityOutcome(
        state=state,
        limit_percent=limit,
        max_difference_percent=max(measured) if measured else None,
        neighbours=adjacent,
        reasons=tuple(reasons),
    )


def _run_point_windows(
    ports: CandidatePorts,
    dataset: DatasetFacts,
    point: GridPoint,
    *,
    split: WalkForwardSplit,
    objective: ObjectiveSpec,
    search_id: str,
    point_index: int,
    budget: SearchBudget,
    time_probe: Callable[[], Decimal] | None,
) -> tuple[WindowOutcome, ...]:
    """Прогнать все окна ряда для одной точки: обучение и проверку, эталонным движком."""
    outcomes: list[WindowOutcome] = []
    for window in split.windows:
        for role in WINDOW_ROLES:
            rows = window_slice(dataset, window, role)
            outcome, _ = _execute_window(
                ports,
                dataset,
                point,
                rows,
                run_label=f"{search_id}:{point_index}:{window.index}:{role}",
                window_index=window.index,
                role=role,
                objective=objective,
            )
            outcomes.append(outcome)
            if time_probe is not None:
                require_run_time(time_probe(), limit_minutes=budget.time_limit_minutes)
    return tuple(outcomes)


def _execute_window(
    ports: CandidatePorts,
    dataset: DatasetFacts,
    point: GridPoint,
    rows: tuple[Candle, ...],
    *,
    run_label: str,
    window_index: int,
    role: str,
    objective: ObjectiveSpec,
) -> tuple[WindowOutcome, MetricsReport]:
    """Один прогон окна: новый порт стратегии под параметры точки, эталонный движок, метрики."""
    run, report, boundary_applied = _run_and_measure(
        ports, dataset, point, rows, run_label=run_label
    )
    outcome = WindowOutcome(
        window_index=window_index,
        role=role,
        run_uid=run_label,
        bars=run.bars,
        first_bar_ts=rows[0].ts,
        last_bar_ts=rows[-1].ts,
        boundary_applied=boundary_applied,
        objective=_objective_of(report, objective.metric, run_label=run_label),
    )
    return outcome, report


def _run_stress_period(
    ports: CandidatePorts,
    dataset: DatasetFacts,
    point: GridPoint,
    period: StressPeriod,
    *,
    objective: ObjectiveSpec,
    search_id: str,
) -> StressPeriodOutcome:
    """Прогон предложенной конфигурации по стресс-периоду (`§11.3`, «что бы случилось»)."""
    rows, contiguous = _period_rows(dataset, period), True
    if not contiguous:
        raise StressPeriodsError("внутренняя отсечка: ряд периода не является отрезком ряда")
    run_label = f"{search_id}:proposal:stress:{period.label}"
    run, report, boundary_applied = _run_and_measure(
        ports, dataset, point, rows, run_label=run_label
    )
    return StressPeriodOutcome(
        label=period.label,
        since=period.since,
        until=period.until,
        run_uid=run_label,
        bars=run.bars,
        boundary_applied=boundary_applied,
        objective=_objective_of(report, objective.metric, run_label=run_label),
        report=report,
    )


def _run_and_measure(
    ports: CandidatePorts,
    dataset: DatasetFacts,
    point: GridPoint,
    rows: tuple[Candle, ...],
    *,
    run_label: str,
) -> tuple[BacktestRun, MetricsReport, bool]:
    """Один прогон рядом с метриками: движок и метрики — эталонные, второго расчёта нет.

    Общая точка для окон поиска и стресс-прогонов: разойтись они могли бы только двумя наборами
    входов, а «тот же прогон» обязан читаться из одного вызова. Новый экземпляр стратегии и модели
    создаётся здесь, потому что оба порта ведут журнал, а экземпляр принадлежит одному прогону
    (`ADR-059` п. 10).

    Граница прекращения торгов передаётся только тому прогону, который кончается этой свечой:
    движок принимает границу ровно на последней свече ряда (`ADR-059` п. 6), и третье поле ответа
    печатает факт применения, а не догадку о нём.
    """
    strategy = _require_decider(ports.strategy_for(point.params))
    execution = _require_executor(ports.execution_for())
    boundary = dataset.last_trading_bar_ts if rows[-1].ts == dataset.last_trading_bar_ts else None
    run = run_bars(
        rows,
        uid=dataset.instrument_uid,
        interval_length=dataset.interval_length,
        strategy_id=dataset.strategy_id,
        strategy=strategy,
        execution=execution,
        initial_cash=dataset.initial_cash,
        last_trading_bar_ts=boundary,
    )
    # Отсечка окна проверяется **до** метрик: отказ обязан называть окно поиска, а не внутренний
    # контроль метрик, иначе «разрез окна» выглядел бы отказом чужого слоя.
    _require_window_trace(run, rows, run_label=run_label)
    report = run_metrics(
        run,
        rows,
        initial_equity=dataset.initial_cash,
        annual_observations=dataset.annual_observations,
    )
    return run, report, boundary is not None


def _require_decider(strategy: StrategyPort) -> StrategyPort:
    """Проверка ответа порта стратегии: без `decide` движку нечем принимать решения.

    Проверяется **тот же** объект, который пойдёт в прогон: отдельная проба порта пустым набором
    параметров создала бы стратегию вне сетки и добавила бы вызов фабрики, которого в поиске нет.
    """
    if not callable(getattr(strategy, "decide", None)):
        raise OptimizationSetupError("порт стратегии вернул объект без метода `decide`")
    return strategy


def _require_executor(execution: ExecutionPort) -> ExecutionPort:
    """Проверка ответа порта исполнения (`§11.2`: модель исполнения обязательна к настройке)."""
    if not callable(getattr(execution, "execute", None)):
        raise OptimizationSetupError("порт исполнения вернул объект без метода `execute`")
    return execution


def _period_rows(dataset: DatasetFacts, period: StressPeriod) -> tuple[Candle, ...]:
    """Свечи полуоткрытого интервала `[since, until)` — подряд идущий отрезок ряда датасета.

    Ряд датасета обязан быть упорядочен по `ts` без дублей (`DatasetFacts`), поэтому свечи
    интервала оказываются соседними позициями ряда, и отдельной проверки связности не нужно.

    Разрыв истории **внутри** периода слоем не определяется: торгового календаря у слоя нет
    (`T-501`, `TZ` §3.7), и придумать, считать ли паузу между свечами дырой или выходным, слой
    не вправе: предупреждение о разрывах истории — половина `T-506`.

    Пустой период — отказ (`StressPeriodsError`): прогон без свечей нельзя назвать стресс-
    проверкой «что бы случилось», которую `§11.3` требует для любой предложенной конфигурации.
    """
    rows = tuple(row for row in dataset.rows if period.since <= row.ts < period.until)
    if not rows:
        raise StressPeriodsError(
            f"стресс-период {period.label!r} ({period.since} … {period.until}) не накрывает ни"
            " одной свечи ряда: прогон пустой, и называть его стресс-проверкой нельзя"
        )
    return rows


def _require_periods(periods: Sequence[StressPeriod]) -> None:
    """Не меньше трёх периодов, и метки не повторяются (`§11.3`)."""
    if len(periods) < MIN_STRESS_PERIODS:
        raise StressPeriodsError(
            f"стресс-периодов передано {len(periods)}, а `§11.3` требует не меньше"
            f" {MIN_STRESS_PERIODS}: обязательный отчёт «что бы случилось» нельзя пропустить"
        )
    labels = [period.label for period in periods]
    duplicates = sorted({label for label in labels if labels.count(label) > 1})
    if duplicates:
        raise StressPeriodsError(
            f"метки стресс-периодов повторяются: {duplicates} — отчёт перестал бы их различать"
        )


def _objective_of(report: MetricsReport, name: str, *, run_label: str) -> MetricValue:
    """Значение цели из готового отчёта: одно имя, ровно одна запись, без пересчёта."""
    found = [item for item in report.scalars if item.name == name]
    if len(found) != 1:
        raise OptimizationRefusalError(
            f"прогон {run_label}: метрика {name!r} встречается в отчёте {len(found)} раз,"
            " ожидалась одна запись закрытого набора"
        )
    return found[0]


def _require_window_trace(run: BacktestRun, rows: Sequence[Candle], *, run_label: str) -> None:
    """Отсечка окна проверяема следом: след прогона обязан покрыть ровно ряд окна.

    Проверяются три факта, и все три — про **окно поиска**, а не про внутренние контроли метрик:
    число баров следа равно числу свечей окна, след покрывает все фазы каждого бара (`ADR-057`
    п. 2: без строки фазы «обновление позиции/кэша» ряд эквити был бы короче прогона), и границы
    следа равны границам ряда окна. Отказ называет окно поиска, а не отказ чужого слоя: он
    исполняется **до** обращения к метрикам.
    """
    bar_labels = {record.bar_ts for record in run.phase_trace}
    phases_expected = run.bars * len(EVENT_PHASES)
    if run.bars != len(rows) or len(bar_labels) != len(rows):
        raise OptimizationRefusalError(
            f"прогон {run_label}: след покрыл {len(bar_labels)} баров при {len(rows)} свечах окна"
            f" и {run.bars} в итоге прогона — след прогона не равен окну ряда"
        )
    if len(run.phase_trace) != phases_expected:
        raise OptimizationRefusalError(
            f"прогон {run_label}: строк следа {len(run.phase_trace)} при {phases_expected}"
            f" (по {len(EVENT_PHASES)} фазы на каждый из {run.bars} баров) — след прогона не равен"
            " окну ряда"
        )
    if run.phase_trace[0].bar_ts != rows[0].ts or run.phase_trace[-1].bar_ts != rows[-1].ts:
        raise OptimizationRefusalError(
            f"прогон {run_label}: границы следа не равны границам окна ряда"
        )


# --- мелкие проверки формы ---------------------------------------------------------------


def _require_positive_int(value: object, name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise OptimizationSetupError(
            f"{name} обязано быть целым положительным числом, получено {value!r}"
        )


def _require_non_negative_int(value: object, name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise OptimizationSetupError(
            f"{name} обязано быть целым неотрицательным числом, получено {value!r}"
        )


def _require_positive_decimal(value: object, name: str) -> None:
    if not isinstance(value, Decimal) or not value.is_finite() or value <= Decimal(0):
        raise OptimizationSetupError(
            f"{name} обязано быть конечным положительным Decimal (`TZ` §15: float для денег"
            f" запрещён), получено {value!r}"
        )
