"""Планировщик прогонов: от манифеста датасета — к названным отрезкам ряда (`TZ` §11.3, `T-505` `R3`).

Основание — срез `R1` (`ADR-061`): там решено, **как** исполняется поиск (фазы бара, разделение
ряда, бюджеты, стресс-периоды, вердикт устойчивости). Этот слой отвечает на другой вопрос —
**что именно** будет прогнано и **чем это объясняется**, пока не запущен ни один прогон. Три
носителя уже заведены, и планировщик их не дублирует:

* манифест датасета (`datasets.py`, `ADR-086`) — ряд назван парой моментов, числом строк,
  длительностью интервала и закрытым перечнем разрывов (`DatasetGap`);
* каталог записей прогона (`run_catalog.py`, `ADR-080`) — форма ссылки на ряд прогона
  (`DatasetReference`) и отпечаток канонической формы свечей;
* оптимизатор (`optimizer.py`, `ADR-061`) — `walk_forward_split`, `grid_points`, `random_points`,
  `SearchBudget`, `StressPeriod`, слова ролей `in_sample`/`out_of_sample`.

Зачем нужен именно этот слой. `ADR-086` п. 9 оставлен открытым остатком: «ссылка строит не этот
срез — у оптимизатора (`T-505`) и у носителя значения прогона (`T-506`) её нет». Разрыв в том, что
манифест объясняет пробелы **полного** ряда, а прогон исполняется на **отрезке** ряда (окне
обучения, окне проверки, стресс-периоде). На отрезке слово «пробелы объяснены» повисает: у носителя
прогона нет ни формы отрезка, ни права требовать, чтобы пропуски этого отрезка были названы.
Планировщик даёт и форму, и требование — и делает это **до** первого прогона, а не задним числом
после зелёного CI.

Что держит этот слой (п. 1–7 оформления `ADR-088`):

1. **Ряд манифеста разворачивается в моменты свечей и обратно сжимается в то же покрытие**
   (`DatasetRange` и `DatasetGap`): если объявленное число строк не сходится с интервалом покрытия
   и с разрывами, отказывает `DeclaredGridError` с причиной из закрытого перечня
   `GRID_REFUSAL_REASONS`. Проверяемая формулировка остатка `ADR-086` п. 9 — «манифест обязан
   разворачиваться в ряд, эквивалентный по форме свечей исходному ряду»: обратимость сверяется
   полностью (`DatasetRange.__eq__`), а не по одному полю.
2. **Отрезок ряда называется закрытым набором ролей** (`SEGMENT_ROLES`) и уникальной подписью.
   Половины окон обучения/проверки и стресс-периоды держат один и тот же носитель отрезка
   (`PlannedSegment`): пара моментов, позиции в развёрнутом ряду, число свечей, разрывы **внутри**
   отрезка и разрыв **на его границе**. Второй грамматики покрытия не заведено: `declared_range()`
   отдаёт тот же `DatasetRange`, чем описывается покрытие датасета.
3. **Разрывы обязаны объяснять отрезок.** Число свечей считается двумя независимыми способами:
   `last_index − first_index + 1` и `позиций_интервала − пропущенных_внутри`; расхождение — отказ.
4. **Бюджет `§11.3` читается до первого прогона.** `ADR-061` п. 6 закрыл половину «что уже
   сосчитано» (нет параллельного пула, нет второго расчёта показателей, нет записи, нет стресс-
   прогонов внутри основного среза). Здесь добавлена предпосылка: потолок точек сверяется **до**
   вызова оптимизатора, а число прогонов пересчитывается из окон и стресс-периодов и не может
   разойтись с планом.
5. **Ограничение времени `§11.3` планировщик не измеряет и не объявляет выполненным.** Своего
   источника времени у слоя нет (тот же запрет, что у движка, `ADR-056` п. 1), факт мерит
   вызывающий слой (`optimizer.require_run_time`). План называет это строкой `PLAN_TIME_NOTE`.
6. **Отчёт «что бы случилось» этим слоем не подменяется.** Отрезок стресс-периода — *предмет*
   ветки `§11.2`, а не сама ветка: числа даёт `packages/backtest/warnings.py`, и план их не считает.
7. **Воспроизводимость плана — значение, а не часы.** Интервалы, моменты и разрывы приходят из
   манифеста, метод, семя и точки — из входа. Отпечатка самого плана у носителя нет: план —
   производное значение от манифеста и входа, и это названо п. 8.4 оформления `ADR-088`, а не
   «не потребовалось».

Чего этот срез **не** делает (п. 9 оформления `ADR-088`, названо, а не изображено): ни одного
прогона (ни порта стратегии, ни порта модели исполнения, ни движка, ни метрик), ни носителя
значения прогона (`ADR-080` остаётся файловым каталогом, таблица-носитель метрик из строки
раздела 11 ТЗ — позицией `ADR-039`), ни страницы и ни карточки прогона (`T-506` `R2`), ни
планировщика расписания (`§11.3` требует падающую задачу с объяснением, а не крон), ни параллельного
пула, ни состояния экземпляра стратегии (`T-402` `R2` ждёт решения заказчика, `docs/HANDOFF.md`
§4 п. 13), ни переноса ссылки на ряд прогона в запись прогона (`DatasetReference` держит ряд
прогона целиком, а не окно — названный остаток п. 9.3).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import Decimal
from types import MappingProxyType
from typing import Final, NoReturn

from packages.backtest.datasets import (
    DatasetGap,
    DatasetManifest,
    DatasetRange,
)
from packages.backtest.optimizer import (
    LAYER_CONCURRENCY,
    MEMORY_BUDGET_NOTE,
    METHOD_TZ_SPELLINGS,
    MIN_STRESS_PERIODS,
    ROLE_IN_SAMPLE,
    ROLE_OUT_OF_SAMPLE,
    SEARCH_METHODS,
    SPLIT_SCHEME_SHIFT_FORWARD,
    WINDOW_ROLES,
    GridAxis,
    GridPoint,
    ObjectiveSpec,
    SearchBudget,
    StressPeriod,
    WalkForwardSplit,
    grid_points,
    random_points,
    walk_forward_split,
)
from packages.backtest.phases import BacktestSetupError

# --- закрытые перечни и границы ---------------------------------------------------------------

#: Роль отрезка ряда. Первые два слова — роли окон оптимизатора (`optimizer.ROLE_*`), третье —
#: предмет ветки «что бы случилось» (`§11.2`). Четвёртого слова нет: план не выдумывает ролей,
#: которых нет ни у разделения ряда, ни у предупреждений.
SEGMENT_ROLE_STRESS: Final = "stress_period"
SEGMENT_ROLES: Final[tuple[str, ...]] = (ROLE_IN_SAMPLE, ROLE_OUT_OF_SAMPLE, SEGMENT_ROLE_STRESS)

#: Ключи сводки покрытия по ролям: сколько отрезков, сколько в них свечей, сколько разрывов
#: внутри и сколько свечей в этих разрывах. Отсутствие роли — ноль, а не отсутствие ключа:
#: «покрытия этого вида нет» обязано читаться числом.
SEGMENT_SUMMARY_KEYS: Final[tuple[str, ...]] = ("segments", "bars", "holes", "missing_bars")

#: Достижимые причины, по которым объявленные факты манифеста не разворачиваются в ряд. Перечень
#: закрытый: «ряд не сошёлся» неотличимо от «ряд короткий», а `ADR-086` требует, чтобы отказ назвал
#: механику расхождения. Каждая причина названа текстом оформления `ADR-088` п. 4 и держится
#: отдельной проверкой среза.
GRID_REFUSAL_REASONS: Final[frozenset[str]] = frozenset(
    {
        "coverage_range_absent",
        "span_not_multiple_of_interval",
        "row_count_diverged_from_grid",
        "gap_endpoint_outside_coverage",
        "gap_step_diverged_from_moments",
        "gaps_overlap",
        "gap_after_is_not_next_bar",
    }
)

#: Разделители меток отрезков. Метка стресс-периода обязана их не содержать, иначе «отрезок
#: периода `x`» перестаёт разбираться однозначно, а сводка покрытия строится по метах.
LABEL_DELIMITERS: Final[tuple[str, str]] = ("[", "]")

#: Форма подписи отрезка: номер окна или мета периода — одной точкой.
_SEGMENT_LABEL_FORMS: Final[tuple[str, str]] = ("{role}[{index}]", "{role}[{label}]")

#: Строка плана про ограничение времени `§11.3`. Планировщик не вправе объявить это ограничение
#: выполненным: у него нет часов, а факт мерит вызывающий слой.
PLAN_TIME_NOTE: Final = (
    "`TZ` §11.3 ограничивает время прогона 30 минутами; факт времени мерит вызывающий слой"
    " (`optimizer.require_run_time`), у планировщика источника времени нет, поэтому план называет"
    " число запланированных прогонов и ничего не говорит о соблюдении лимита"
)


# --- отказы ----------------------------------------------------------------------------------


class RunPlanError(BacktestSetupError):
    """План прогонов не составился. Общий предок четырёх отказов слоя.

    Класс наследует `phases.BacktestSetupError` по той же механике, что и отказы оптимизатора
    (`ADR-061` п. 9): предок закреплён контрактом состава пакетов, и второй корневой отказ в одном
    пакете завести нельзя.
    """


class PlanSetupError(RunPlanError):
    """Вход планировщика назван криво: метод, семя, подписи, окно ряда или отрезок.

    Отказ отделён от `DeclaredGridError`: «вызывающий слой ошибся во входе» и «манифест противоречит
    себе» — разные ответы оператору, и смешав их, слой лишил бы отказа адреса.
    """


class DeclaredGridError(RunPlanError):
    """Объявленные факты манифеста не разворачиваются в ряд; причина — из `GRID_REFUSAL_REASONS`.

    Отказ отделён от отказов `datasets.py` (`ADR-086`): те проверяют **форму** манифеста и
    совпадение отпечатка, и форма проходит при ряде, который не сходится с интервалом покрытия.
    Два расхождения, найденные этим срезом (оформление `ADR-088` п. 3): разброс моментов покрытия,
    не кратный длительности интервала, и число строк, не равное «позиций интервала минус
    пропущенные бары». Оба декодируются зелёным до этого слоя.
    """


class PlanBudgetError(RunPlanError):
    """Бюджет `§11.3` превышается ещё до первого прогона: план обязан отказаться, а не усечься.

    `ADR-061` п. 6 запрещает усечение сетки; этот класс — предпосылка того же правила: план не
    строится на наборе точек, который оптимизатор отверг бы при вызове.
    """


class PlanStressError(RunPlanError):
    """Стресс-периодов меньше `MIN_STRESS_PERIODS`, метки повторяются, или период вне ряда.

    Отделён от `optimizer.StressPeriodsError` на тех же правах: `§11.3` делает отчёт «что бы
    случилось» обязательным для **любой** предложенной конфигурации, и план, принявший два периода,
    предложил бы параметры без половины доказательства.
    """


def _refuse_grid(reason: str, detail: str) -> NoReturn:
    """Единственная точка `DeclaredGridError` с причиной: причина обязана быть из закрытого перечня."""
    if reason not in GRID_REFUSAL_REASONS:
        raise PlanSetupError(
            f"причина отказа ряда {reason!r} вне закрытого перечня {sorted(GRID_REFUSAL_REASONS)}"
        )
    raise DeclaredGridError(f"ряд манифеста не разворачивается ({reason}): {detail}")


def _require_position_int(value: object, name: str) -> int:
    """Неотрицательное целое позиции (в отличие от `_require_positive_int` оптимизатора).

    Нулевая позиция — законное начало ряда, поэтому ноль здесь разрешён; `bool` отвергается по той
    же причине, что и в остальных слоях пакета: `True` как позиция — это не число, а опечатка.
    """
    if isinstance(value, bool) or not isinstance(value, int):
        raise PlanSetupError(f"{name} обязано быть целым числом позиции, получено {value!r}")
    if value < 0:
        raise PlanSetupError(f"{name} обязано быть неотрицательным, получено {value}")
    return value


def _require_plain_label(value: object, name: str) -> str:
    """Подпись без разделителей, перевода строки и пустоты: она входит в метку отрезка."""
    if not isinstance(value, str) or not value.strip():
        raise PlanSetupError(f"{name} обязано быть непустой строкой")
    if "\n" in value or "\r" in value:
        raise PlanSetupError(f"{name} не должно содержать перевода строки: метка читается в одну")
    for delimiter in LABEL_DELIMITERS:
        if delimiter in value:
            raise PlanSetupError(
                f"{name} не должно содержать разделителя меток {delimiter!r}: метки отрезков"
                " перестали бы разбираться однозначно, а сводка покрытия строится по метам"
            )
    return value


def _check_segment_label(role: str, label: str) -> str:
    """Метка отрезка: роль плюс заключённый в разделители простой компонент.

    Форма одна (`_SEGMENT_LABEL_FORMS`), и она обязана читаться обратно: иначе `stress_segment`
    не отличил бы метку периода от номера окна, а сводка покрытия строится именно по меткам.
    Компонент внутри разделителей обязан быть «простым» — без переводов строки и без самих
    разделителей: мета периода приходит от вызывающего слоя, и `[[` внутри неё сломали бы разбор.
    """
    if not isinstance(label, str) or not label.strip():
        raise PlanSetupError("метка отрезка обязана быть непустой строкой")
    if "\n" in label or "\r" in label:
        raise PlanSetupError(
            "метка отрезка не должна содержать перевода строки: метка читается в одну строку"
        )
    prefix = f"{role}["
    if not label.startswith(prefix) or not label.endswith("]"):
        raise PlanSetupError(
            f"метка отрезка {label!r} не построены формой `{prefix}` + компонент + `]`:"
            " метка обязана читаться обратно (`ADR-088` п. 2)"
        )
    inner = label[len(prefix) : -1]
    if not inner:
        raise PlanSetupError(
            f"метка отрезка {label!r} не называет ни номера окна, ни метки периода"
        )
    for delimiter in LABEL_DELIMITERS:
        if delimiter in inner:
            raise PlanSetupError(
                f"компонент метки {label!r} содержит разделитель меток {delimiter!r}: метки"
                " отрезков перестали бы разбираться однозначно, а сводка покрытия строится по метам"
            )
    return inner


# --- отрезок ряда -----------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PlannedSegment:
    """Отрезок ряда: роль, подпись, позиции в развёрнутом ряду и разрывы внутри и на границе.

    Пара `first_bar_index`/`last_bar_index` держится рядом с парой моментов намеренно: пропуск
    **на границе** отрезка — то, чего у носителя прогона нет вовсе. Прогон окна заканчивается свечой
    `last_bar_ts`, а следующий прогон начинается свечой `boundary_gap.after_bar_ts`: если этот
    переход не назван, пропущенные бары между прогонами выглядят так, будто их нет.

    Число свечей считается **двумя независимыми способами**: как `last_index − first_index + 1` и
    как `позиций_интервала − пропущенных_внутри`. Расхождение — отказ, а не одно из двух чисел.
    """

    role: str
    label: str
    window_index: int | None
    instrument_uid: str
    interval: str
    interval_length: timedelta
    first_bar_index: int
    last_bar_index: int
    rows: int
    first_bar_ts: datetime
    last_bar_ts: datetime
    gaps_inside: tuple[DatasetGap, ...]
    boundary_gap: DatasetGap | None

    def __post_init__(self) -> None:
        if self.role not in SEGMENT_ROLES:
            raise PlanSetupError(
                f"роль отрезка {self.role!r} вне закрытого перечня {SEGMENT_ROLES} (`ADR-088` п. 2)"
            )
        _check_segment_label(self.role, self.label)
        if self.role == SEGMENT_ROLE_STRESS:
            if self.window_index is not None:
                raise PlanSetupError(f"у отрезка роли {SEGMENT_ROLE_STRESS!r} окна нет")
        elif self.window_index is None:
            raise PlanSetupError(f"у отрезка роли {self.role!r} обязан быть номер окна от нуля")
        else:
            _require_position_int(self.window_index, "номер окна отрезка")
        _require_position_int(self.first_bar_index, "первая позиция отрезка")
        _require_position_int(self.last_bar_index, "последняя позиция отрезка")
        if self.first_bar_index > self.last_bar_index:
            raise PlanSetupError(
                f"отрезок {self.label!r}: первая позиция {self.first_bar_index} позже последней"
                f" {self.last_bar_index}"
            )
        _require_position_int(self.rows, "число свечей отрезка")
        if self.rows == 0:
            raise PlanSetupError(f"отрезок {self.label!r} не содержит ни одной свечи")
        if self.rows != self.last_bar_index - self.first_bar_index + 1:
            raise PlanSetupError(
                f"отрезок {self.label!r}: свечей {self.rows}, а позиций"
                f" {self.last_bar_index - self.first_bar_index + 1}: счёт по позициям и счёт по"
                " числу свечей разошлись"
            )
        span_positions = self._check_moments()
        self._check_gaps(span_positions)

    def _check_moments(self) -> int:
        """Первая мера отрезка: пары моментов достаточно, чтобы посчитать позиции интервала."""
        span = self.last_bar_ts - self.first_bar_ts
        if self.rows == 1:
            if span != timedelta(0):
                raise PlanSetupError(
                    f"отрезок {self.label!r}: одна свеча объявлена с разбросом моментов {span}"
                )
            return 1
        if span <= timedelta(0):
            raise PlanSetupError(
                f"отрезок {self.label!r}: последняя свеча"
                f" {self.last_bar_ts.isoformat()} не позже первой"
                f" {self.first_bar_ts.isoformat()}"
            )
        if span % self.interval_length:
            _refuse_grid(
                "span_not_multiple_of_interval",
                f"отрезок {self.label!r}: разброс моментов {span} не кратен длительности"
                f" интервала {self.interval_length}",
            )
        return int(span // self.interval_length) + 1

    def _check_gaps(self, span_positions: int) -> None:
        """Вторая мера отрезка и разбор разрывов: внутри границ, по порядку, без наложений."""
        missing = sum(gap.missing_bars for gap in self.gaps_inside)
        if span_positions - missing != self.rows:
            raise PlanSetupError(
                f"отрезок {self.label!r}: свечей {self.rows}, позиций интервала"
                f" {span_positions}, пропущенных внутри {missing} — объявленные разрывы не"
                " объясняют отрезок (`ADR-088` п. 3)"
            )
        previous_after: datetime | None = None
        for gap in self.gaps_inside:
            if gap.instrument_uid != self.instrument_uid or gap.interval != self.interval:
                raise PlanSetupError(
                    f"разрыв внутри отрезка {self.label!r} назван"
                    f" {gap.instrument_uid!r} {gap.interval!r}, а отрезок принадлежит"
                    f" {self.instrument_uid!r} {self.interval!r}"
                )
            if not (self.first_bar_ts <= gap.before_bar_ts < gap.after_bar_ts <= self.last_bar_ts):
                raise PlanSetupError(
                    f"разрыв {gap.before_bar_ts.isoformat()}→{gap.after_bar_ts.isoformat()}"
                    f" выходит за границы отрезка {self.label!r}"
                )
            if previous_after is not None and gap.before_bar_ts < previous_after:
                raise PlanSetupError(
                    f"разрывы отрезка {self.label!r} перекрываются или идут не по порядку:"
                    f" {gap.before_bar_ts.isoformat()} раньше конца предыдущего"
                    f" {previous_after.isoformat()}"
                )
            previous_after = gap.after_bar_ts
        if self.boundary_gap is None:
            return
        if self.boundary_gap.before_bar_ts != self.last_bar_ts:
            raise PlanSetupError(
                f"разрыв на границе отрезка {self.label!r} начинается"
                f" {self.boundary_gap.before_bar_ts.isoformat()}, а отрезок кончается"
                f" {self.last_bar_ts.isoformat()}"
            )
        if self.boundary_gap.after_bar_ts <= self.last_bar_ts:
            raise PlanSetupError(
                f"разрыв на границе отрезка {self.label!r} обязан вести вперёд, получено"
                f" {self.boundary_gap.after_bar_ts.isoformat()}"
            )

    def declared_range(self) -> DatasetRange:
        """Покрытие отрезка тем же носителем, чем описано покрытие датасета (`ADR-086` п. 2).

        Второй грамматики покрытия слой не заводит: отрезок описывается той же парой моментов,
        длительностью интервала и числом свечей, и потому его можно сверить с рядом, собранным из
        свечей, общим `.measure()`/`.grid()` без новой формы.
        """
        return declared_range_of(
            self.first_bar_ts,
            self.last_bar_ts,
            self.rows,
            instrument_uid=self.instrument_uid,
            interval=self.interval,
            interval_length=self.interval_length,
        )

    def grid(self) -> tuple[object, ...]:
        """Покрытие отрезка в форме ссылки прогона — той же грамматикой, что `DatasetRange.grid()`."""
        return self.declared_range().grid()


@dataclass(frozen=True, slots=True)
class DeclaredGrid:
    """Развёрнутый ряд манифеста: моменты свечей по порядку и разрывы с их позициями.

    Порядок позиций — часть воспроизводимости: окно ряда задаётся позициями, и тот же манифест при
    ином порядке моментов дал бы другое окно, поэтому ряд обязан быть строго возрастающим.

    `gap_bars` держит позиции пары границ каждого разрыва: разрыв объясняет ряд только тогда, когда
    его правая граница — **следующая** свеча развёрнутого ряда. Это следствие построения (левая
    граница и `step_intervals` определяют ровно `step − 1` пропущенных позиций), поэтому здесь оно
    держится как внутренний контроль значения: при ручной сборке `DeclaredGrid` нарушение соседства
    читается причиной `gap_after_is_not_next_bar`.
    """

    instrument_uid: str
    interval: str
    interval_length: timedelta
    span_positions: int
    moments: tuple[datetime, ...]
    gaps: tuple[DatasetGap, ...]
    gap_bars: tuple[tuple[int, int, DatasetGap], ...]

    @property
    def rows(self) -> int:
        """Свечи ряда: длина развёрнутых моментов."""
        return len(self.moments)

    @property
    def holes(self) -> int:
        """Сколько разрывов объявлено для этого ряда."""
        return len(self.gaps)

    @property
    def missing_bars(self) -> int:
        """Свечи, которых в покрытии нет: сумма объявленных разрывов."""
        return sum(gap.missing_bars for gap in self.gaps)

    def declared_range(self) -> DatasetRange:
        """Покрытие ряда — тем же носителем `ADR-086`, чем оно объявлено в манифесте."""
        return declared_range_of(
            self.moments[0],
            self.moments[-1],
            len(self.moments),
            instrument_uid=self.instrument_uid,
            interval=self.interval,
            interval_length=self.interval_length,
        )

    def __post_init__(self) -> None:
        if not self.moments:
            raise DeclaredGridError(
                "ряд манифеста пуст: покрытие обязано называть первую и последнюю свечу"
            )
        for earlier, later in zip(self.moments, self.moments[1:], strict=False):
            if later <= earlier:
                raise DeclaredGridError(
                    f"моменты ряда идут не по порядку: {later.isoformat()} не позже"
                    f" {earlier.isoformat()}"
                )
        if len(self.gaps) != len(self.gap_bars):
            raise DeclaredGridError(
                f"разрывов объявлено {len(self.gaps)}, а позиций у них {len(self.gap_bars)}"
            )
        for left, right, gap in self.gap_bars:
            if not (0 <= left < right < len(self.moments)):
                raise DeclaredGridError(
                    f"разрыв {gap.before_bar_ts.isoformat()}→{gap.after_bar_ts.isoformat()}"
                    f" стоит на позициях {left}..{right} вне ряда длиной {len(self.moments)}"
                )
            if self.moments[left] != gap.before_bar_ts or self.moments[right] != gap.after_bar_ts:
                raise DeclaredGridError(
                    f"разрыв {gap.before_bar_ts.isoformat()}→{gap.after_bar_ts.isoformat()}"
                    f" назван позициями {left}..{right}, а на них стоят другие моменты"
                )
            if right != left + 1:
                _refuse_grid(
                    "gap_after_is_not_next_bar",
                    f"разрыв {gap.before_bar_ts.isoformat()}→{gap.after_bar_ts.isoformat()} стоит"
                    f" на позициях {left}..{right}: правая граница не является следующей свечой"
                    f" ряда, то есть между его границами есть необъяснённая дыра",
                )
        if self.span_positions != len(self.moments) + self.missing_bars:
            _refuse_grid(
                "row_count_diverged_from_grid",
                f"позиций интервала {self.span_positions}, свечей {len(self.moments)},"
                f" пропущенных {self.missing_bars}",
            )

    def segment(
        self,
        start: int,
        stop: int,
        *,
        role: str,
        window_index: int | None = None,
        label: str,
    ) -> PlannedSegment:
        """Отрезок ряда полуоткрытым интервалом позиций `[start, stop)`.

        Разрыв **внутри** отрезка — тот, у которого обе границы лежат внутри; разрыв **на границе** —
        тот, чья левая граница есть последняя свеча отрезка. Третьего вида нет: у разрыва две
        границы, и иная раскладка означала бы, что отрезок разорван изнутри, а это противоречит
        непрерывности позиций.
        """
        _require_position_int(start, "начало отрезка")
        _require_position_int(stop, "конец отрезка")
        if start >= stop or stop > len(self.moments):
            raise PlanSetupError(f"отрезок [{start}, {stop}) вне ряда длиной {len(self.moments)}")
        inside: list[DatasetGap] = []
        boundary: DatasetGap | None = None
        for left, right, gap in self.gap_bars:
            if left >= start and right <= stop - 1:
                inside.append(gap)
            elif left == stop - 1 and right == stop and stop < len(self.moments):
                # разрыв между последней свечой отрезка и следующей свечой ряда: он обязан быть
                # назван, иначе прогоны двух соседних окон выглядели бы непрерывными
                boundary = gap
        return PlannedSegment(
            role=role,
            label=label,
            window_index=window_index,
            instrument_uid=self.instrument_uid,
            interval=self.interval,
            interval_length=self.interval_length,
            first_bar_index=start,
            last_bar_index=stop - 1,
            rows=stop - start,
            first_bar_ts=self.moments[start],
            last_bar_ts=self.moments[stop - 1],
            gaps_inside=tuple(inside),
            boundary_gap=boundary,
        )

    def period_segment(self, period: StressPeriod, *, label: str) -> PlannedSegment:
        """Отрезок стресс-периода: свечи полуоткрытого интервала `[since, until)`.

        Если внутри интервала нет ни одной свечи, отказывает `PlanStressError`: `§11.3` делает
        отчёт «что бы случилось» обязательным, а о периоде без свечей отчёта быть не может.
        """
        first: int | None = None
        last: int | None = None
        for position, moment in enumerate(self.moments):
            if period.since <= moment < period.until:
                if first is None:
                    first = position
                last = position
        if first is None or last is None:
            raise PlanStressError(
                f"стресс-период {period.label!r} не содержит ни одной свечи ряда"
                f" [{self.moments[0].isoformat()}, {self.moments[-1].isoformat()}] — отчёта «что бы"
                " случилось» о нём быть не может (`TZ` §11.3)"
            )
        return self.segment(first, last + 1, role=SEGMENT_ROLE_STRESS, label=label)

    def period_clipped(self, period: StressPeriod) -> bool:
        """Выходит ли период за покрытие: тогда отрезок — срезанная половина интервала."""
        coverage_end = self.moments[-1] + self.interval_length
        return period.since < self.moments[0] or period.until > coverage_end


# --- формы бюджета и плана ---------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PlanBudgetUse:
    """Что план берёт из бюджетов `§11.3` и чего он не обещает.

    Поля — значения, а не расчёты: `workers_allowed` читается из `SearchBudget.workers_limit`
    (`2` на dev-сервере и `4` на проде по контуру), `workers_planned` — единственное число
    параллельности слоя (`optimizer.LAYER_CONCURRENCY`). Строки `time_note` и `memory_note` держатся
    текстом ограничителей слоя, а не пересказом: пересказ разошёлся бы с тем, что читает контракт
    состава (`ADR-061` п. 6).
    """

    contour: str
    max_grid_points: int
    grid_points_total: int
    points_planned: int
    time_limit_minutes: Decimal
    workers_allowed: int
    workers_planned: int
    time_note: str
    memory_note: str

    def __post_init__(self) -> None:
        if self.points_planned > self.max_grid_points:
            raise PlanBudgetError(
                f"точек запланировано {self.points_planned}, а потолок `§11.3` —"
                f" {self.max_grid_points}: план отказывает, а не усекает сетку (`ADR-061` п. 6)"
            )
        if self.points_planned > self.grid_points_total:
            raise PlanBudgetError(
                f"точек запланировано {self.points_planned}, а вся сетка —"
                f" {self.grid_points_total}: запланировать больше точек, чем их есть на осях,"
                " планировщик не вправе"
            )
        if self.workers_planned > self.workers_allowed:
            raise PlanBudgetError(
                f"слой обещает {self.workers_planned} одновременно, а контуру {self.contour!r}"
                f" разрешено {self.workers_allowed} (`TZ` §11.3)"
            )


def _runs_per_point(split: WalkForwardSplit) -> int:
    """Прогонов на одну точку: по одному прогону на половину окна (`ADR-061` п. 3).

    Число половин окна читается перечнем ролей оптимизатора, а не литералом: иначе «половина окна»
    появилась бы в двух местах, и правка `WINDOW_ROLES` разъехалась бы с числом прогонов плана.
    """
    return len(WINDOW_ROLES) * len(split.windows)


@dataclass(frozen=True, slots=True)
class RunPlan:
    """План прогонов: метод, точки, окна ряда, стресс-периоды, бюджеты и покрытие ролями.

    Число прогонов считается **двумя независимыми способами**: как
    `точек × (2 × окон) + отрезков стресс-периодов` и как сумма свечей по отрезкам окон против
    покрытия ряда (`uncovered_trailing_bars` — то, что разделение ряда называет непокрытым). Оба
    счёта пересчитываются здесь, и расхождение — отказ.

    Ни даты, ни отпечатка плана у носителя нет: план — производное значение от манифеста (`ADR-086`)
    и от входа, и это названо `ADR-088` п. 8.4, а не спрятано под «не потребовалось».
    """

    plan_id: str
    dataset_uid: str
    dataset_rows_sha256: str
    instrument_uid: str
    interval: str
    interval_length: timedelta
    grid: DeclaredGrid
    method: str
    seed: int | None
    axes: tuple[GridAxis, ...]
    points: tuple[GridPoint, ...]
    objective: ObjectiveSpec
    budget: SearchBudget
    budget_use: PlanBudgetUse
    split: WalkForwardSplit
    segments: tuple[PlannedSegment, ...]
    stress_segments: tuple[PlannedSegment, ...]
    periods: tuple[StressPeriod, ...]
    periods_outside_coverage: tuple[str, ...]
    runs_per_point: int
    runs_planned: int
    uncovered_trailing_bars: int

    def __post_init__(self) -> None:
        _require_plain_label(self.plan_id, "подпись плана")
        if not self.dataset_uid.strip():
            raise PlanSetupError("идентификатор датасета обязан быть непустой строкой")
        if not self.dataset_rows_sha256:
            raise PlanSetupError(
                "отпечаток канонической формы ряда обязан быть назван: план обязан отвечать, на"
                " каком ряде он построен (грамматику отпечатка держит `ADR-086`)"
            )
        if self.method not in SEARCH_METHODS:
            raise PlanSetupError(
                f"метод {self.method!r} вне перечня {SEARCH_METHODS} (написания ТЗ:"
                f" {sorted(METHOD_TZ_SPELLINGS.values())})"
            )
        if (self.method == "random") != (self.seed is not None):
            raise PlanSetupError(
                "случайный выбор обязан иметь семя, а сетка — не иметь: раздельный генератор с"
                " семеним требует воспроизводимости `§13.3` п. 8 (то же правило держит"
                " `optimizer.SearchReport`)"
            )
        if not self.points:
            raise PlanSetupError(
                f"план {self.plan_id!r} без точек сетки: предлагать нечего, и отказ обязан быть"
                " здесь, а не пустым ответом"
            )
        if len(self.points) > self.budget.max_grid_points:
            raise PlanBudgetError(
                f"план содержит {len(self.points)} точек при потолке `§11.3`"
                f" {self.budget.max_grid_points}: отказ, а не усечение (`ADR-061` п. 6)"
            )
        if len(self.periods) < MIN_STRESS_PERIODS:
            raise PlanStressError(
                f"стресс-периодов {len(self.periods)}, а `TZ` §11.3 требует не меньше"
                f" {MIN_STRESS_PERIODS}"
            )
        if len(self.stress_segments) != len(self.periods):
            raise PlanStressError(
                f"стресс-периодов {len(self.periods)}, а отрезков под них"
                f" {len(self.stress_segments)}: у каждого периода обязан быть свой отрезок"
            )
        expected_runs = _runs_per_point(self.split)
        if self.runs_per_point != expected_runs:
            raise PlanSetupError(
                f"прогонов на точку {self.runs_per_point}, а разделение ряда даёт"
                f" {expected_runs} (по прогону на половину окна)"
            )
        if len(self.segments) != expected_runs:
            raise PlanSetupError(
                f"отрезков окон {len(self.segments)}, а разделение ряда ждёт {expected_runs}"
            )
        expected_total = len(self.points) * expected_runs + len(self.stress_segments)
        if self.runs_planned != expected_total:
            raise PlanSetupError(
                f"запланировано прогонов {self.runs_planned}, второй счёт даёт"
                f" {len(self.points)} × {expected_runs} +"
                f" {len(self.stress_segments)} = {expected_total}"
            )
        self._check_window_segments()
        self._check_stress_segments()
        self._check_coverage()
        self._hole_counts()

    def _check_window_segments(self) -> None:
        """Отрезки окон: набор пар «окно + роль» обязан сойтись с разделением ряда (`ADR-061` п. 3)."""
        pairs: list[tuple[int, str]] = []
        for segment in self.segments:
            if segment.window_index is None:
                raise PlanSetupError(
                    f"отрезок {segment.label!r} стоит среди окон, а номера окна не имеет"
                )
            if segment.role not in WINDOW_ROLES:
                raise PlanSetupError(f"роль {segment.role!r} вне ролей окна {WINDOW_ROLES}")
            pairs.append((segment.window_index, segment.role))
        if pairs != sorted(pairs):
            raise PlanSetupError(
                f"отрезки окон идут не по порядку: {pairs} — сводка покрытия и число прогонов"
                " читались бы из порядка подачи, а не из разделения ряда"
            )
        expected = {(window.index, role) for window in self.split.windows for role in WINDOW_ROLES}
        if set(pairs) != expected:
            raise PlanSetupError(
                f"набор отрезков окон {sorted(pairs)} не равен набору окон разделения ряда"
                f" {sorted(expected)}"
            )
        for window in self.split.windows:
            for role, (start, stop) in (
                (ROLE_IN_SAMPLE, (window.train_start, window.train_stop)),
                (ROLE_OUT_OF_SAMPLE, (window.test_start, window.test_stop)),
            ):
                segment = self.window_segment(window.index, role)
                if (segment.first_bar_index, segment.last_bar_index + 1) != (start, stop):
                    raise PlanSetupError(
                        f"окно {window.index} роли {role!r}: план берёт"
                        f" [{segment.first_bar_index}, {segment.last_bar_index + 1}), а разделение"
                        f" ряда даёт [{start}, {stop})"
                    )

    def _check_stress_segments(self) -> None:
        """Стресс-отрезки: роль одна, номеров окна нет, мет за покрытием ряда в плане нет."""
        if any(segment.role != SEGMENT_ROLE_STRESS for segment in self.stress_segments):
            raise PlanSetupError(
                f"среди стресс-отрезков встретилась роль не {SEGMENT_ROLE_STRESS!r}"
            )
        if any(segment.window_index is not None for segment in self.stress_segments):
            raise PlanSetupError(f"у отрезка роли {SEGMENT_ROLE_STRESS!r} не должно быть окна")
        if len(self.periods_outside_coverage) > len(self.periods):
            raise PlanSetupError("список периодов вне покрытия длиннее списка самих периодов")
        for label in self.periods_outside_coverage:
            _require_plain_label(label, "метка периода вне покрытия")
            if not any(period.label == label for period in self.periods):
                raise PlanSetupError(
                    f"метка {label!r} названа вне покрытия, но такого периода в плане нет"
                )

    def _check_coverage(self) -> None:
        """Покрытие: подписи уникальны, все отрезки принадлежат ряду плана, хвост ряда сходится."""
        labels = [segment.label for segment in (*self.segments, *self.stress_segments)]
        if len(labels) != len(set(labels)):
            raise PlanSetupError(
                "подписи отрезков не уникальны: сводка покрытия перестала бы отвечать, что именно"
                " прогнано"
            )
        earliest = min(segment.first_bar_ts for segment in self.segments)
        for segment in (*self.segments, *self.stress_segments):
            if segment.instrument_uid != self.instrument_uid or segment.interval != self.interval:
                raise PlanSetupError(
                    f"отрезок {segment.label!r} назван {segment.instrument_uid!r}"
                    f" {segment.interval!r}, а план относится к {self.instrument_uid!r}"
                    f" {self.interval!r}"
                )
            if segment.interval_length != self.interval_length:
                raise PlanSetupError(
                    f"отрезок {segment.label!r} держит длительность интервала"
                    f" {segment.interval_length}, у плана — {self.interval_length}"
                )
            if segment.first_bar_ts < earliest:
                raise PlanSetupError(
                    f"отрезок {segment.label!r} начинается раньше самой ранней свечи окон плана"
                )
        covered = sum(segment.rows for segment in self.segments)
        blocks = (self.split.train_bars + self.split.test_bars) * len(self.split.windows)
        if covered != blocks:
            raise PlanSetupError(
                f"свечей в отрезках окон {covered}, а разделение ряда даёт {blocks} свечей"
                f" ({len(self.split.windows)} окна по"
                f" {self.split.train_bars}+{self.split.test_bars})"
            )
        if self.split.row_count != self.grid.rows:
            raise PlanSetupError(
                f"разделение ряда построено на {self.split.row_count} свечах, а манифест разворачивается"
                f" в ряд {self.grid.rows}: окно плана читалось бы из ряда, которого у датасета нет"
            )
        if covered + self.uncovered_trailing_bars != self.split.row_count:
            raise PlanSetupError(
                f"покрыто {covered} свечей и названо {self.uncovered_trailing_bars} незакрытых,"
                f" а в ряду манифеста {self.split.row_count}"
            )

    def _hole_counts(self) -> MappingProxyType[str, int]:
        """Чем объяснены разрывы ряда: внутри отрезков, на границах, в хвосте.

        Четыре числа сходятся тождеством: `row_holes = inside_segments + on_boundaries +
        uncovered_tail`. Пустого ответа у меры нет: ноль означает «таких разрывов нет», а не
        «мы не смотрели» (тот же приём, что `ADR-062` п. 3 у исходов предупреждений).

        Это же — перевод остатка `ADR-086` п. 9 на язык прогона: манифест объясняет пробелы
        **полного** ряда, а прогон исполняется на отрезках. Разрыв, который не попал ни в один
        отрезок окон и не лежит в названном незакрытом хвосте ряда, просто не был запланирован —
        и слово «пробелы объяснены» было бы утверждением о другом ряде. Пересчёт держит значение,
        а не поле: поля сводки не могли бы разойтись с рядом незамеченными.
        """
        inside = 0
        boundary = 0
        attributed: set[tuple[object, ...]] = set()
        for segment in self.segments:
            for gap in segment.gaps_inside:
                key = gap.measure()
                if key in attributed:
                    raise PlanSetupError(
                        f"разрыв {gap.before_bar_ts.isoformat()}→{gap.after_bar_ts.isoformat()}"
                        " приписан двум отрезкам окон сразу: сводка покрытия посчитала"
                        " бы его дважды"
                    )
                attributed.add(key)
                inside += 1
            if segment.boundary_gap is not None:
                key = segment.boundary_gap.measure()
                if key in attributed:
                    raise PlanSetupError(
                        f"разрыв на границе отрезка {segment.label!r} приписан ему же дважды"
                    )
                attributed.add(key)
                boundary += 1
        foreign = sorted(attributed - {gap.measure() for gap in self.grid.gaps})
        if foreign:
            raise PlanSetupError(
                "отрезки плана ссылаются на разрывы, которых в ряду манифеста" f" нет: {foreign}"
            )
        covered_last = self.split.row_count - self.uncovered_trailing_bars
        unexplained = [gap for gap in self.grid.gaps if gap.measure() not in attributed]
        for gap in unexplained:
            left = self.grid.moments.index(gap.before_bar_ts)
            if left < covered_last:
                raise PlanSetupError(
                    f"разрыв {gap.before_bar_ts.isoformat()}→{gap.after_bar_ts.isoformat()}"
                    " не объяснён ни одним отрезком плана и не лежит в незакрытом"
                    " хвосте ряда: план проглотил пробел, которого не"
                    " планировал (`ADR-088` п. 3)"
                )
        return MappingProxyType(
            {
                "row_holes": len(self.grid.gaps),
                "inside_segments": inside,
                "on_boundaries": boundary,
                "uncovered_tail": len(unexplained),
            }
        )

    def hole_explanation(self) -> MappingProxyType[str, int]:
        """Сводка объяснённых разрывов ряда четырьмя числами.

        Значение пересчитывается заново: поля сводки не могли бы разойтись с рядом незамеченными,
        и одновременно мера не была бы полем, которое можно переписать при сборке плана.
        """
        return self._hole_counts()

    def window_segment(self, window_index: int, role: str) -> PlannedSegment:
        """Отрезок половины окна по номеру окна и роли."""
        for segment in self.segments:
            if segment.window_index == window_index and segment.role == role:
                return segment
        raise PlanSetupError(
            f"в плане нет отрезка окна {window_index} роли {role!r} (роли окна: {WINDOW_ROLES})"
        )

    def stress_segment(self, period_label: str) -> PlannedSegment:
        """Отрезок стресс-периода по его метке (форма подписи — `_SEGMENT_LABEL_FORMS[1]`)."""
        label = _segment_label(SEGMENT_ROLE_STRESS, period_label)
        for segment in self.stress_segments:
            if segment.label == label:
                return segment
        raise PlanSetupError(f"в плане нет отрезка стресс-периода {period_label!r}")

    def coverage_counts(self) -> MappingProxyType[str, MappingProxyType[str, int]]:
        """Сводка покрытия ролями: отрезки, свечи, разрывы внутри, свечи в разрывах.

        Мера «чем объяснён ряд» — доли, а не голое число: ноль разрывов у отрезка означает, что
        объяснять нечего, а сумма разрывов всех отрезков обязана сойтись с числом разрывов ряда —
        иначе часть пробелов в прогнанных окнах остаётся необъяснённой. Обе меры считает этот слой,
        и у обеих нет пустого ответа.
        """
        counts: dict[str, dict[str, int]] = {
            role: {key: 0 for key in SEGMENT_SUMMARY_KEYS} for role in SEGMENT_ROLES
        }
        for segment in (*self.segments, *self.stress_segments):
            bucket = counts[segment.role]
            bucket["segments"] += 1
            bucket["bars"] += segment.rows
            bucket["holes"] += len(segment.gaps_inside)
            bucket["missing_bars"] += sum(gap.missing_bars for gap in segment.gaps_inside)
        return MappingProxyType(
            {role: MappingProxyType(dict(counts[role])) for role in SEGMENT_ROLES}
        )


# --- развёртывание ряда и построение плана -----------------------------------------------------


def _gap_bounds(
    gap: DatasetGap, moments: Sequence[datetime], interval_length: timedelta
) -> tuple[int, int]:
    """Позиции границ разрыва в развёрнутом ряду; обе обязаны быть свечами этого ряда.

    Три проверки, и каждая со своим словом из `GRID_REFUSAL_REASONS`:

    * левая и правая границы обязаны стоять среди свечей покрытия — иначе разрыв относится к ряду,
      которого в покрытии нет (`gap_endpoint_outside_coverage`);
    * длина разрыва обязана равняться `step_intervals × длительность интервала`: `DatasetGap`
      держит равенство `missing_bars = step_intervals − 1`, но **не** сверяет моменты пары с
      `step_intervals`, поэтому манифест с парой моментов через пять интервалов и `step_intervals
      = 2` декодируется зелёным (`ADR-088` п. 3.2 — находка этого среза);
    * позиции границ читаются из развёрнутого ряда, и именно обратимость «развёрнутый ряд ↔
      объявленное покрытие» доказывает полноту перечня разрывов.
    """
    if gap.before_bar_ts not in moments or gap.after_bar_ts not in moments:
        _refuse_grid(
            "gap_endpoint_outside_coverage",
            f"разрыв {gap.before_bar_ts.isoformat()}→{gap.after_bar_ts.isoformat()} назван"
            " моментом, которого нет среди свечей развёрнутого покрытия",
        )
    if (gap.after_bar_ts - gap.before_bar_ts) != gap.step_intervals * interval_length:
        _refuse_grid(
            "gap_step_diverged_from_moments",
            f"разрыв {gap.before_bar_ts.isoformat()}→{gap.after_bar_ts.isoformat()} объявлен"
            f" шагом {gap.step_intervals} интервала, а между его моментами"
            f" {(gap.after_bar_ts - gap.before_bar_ts) // interval_length} интервалов",
        )
    return (moments.index(gap.before_bar_ts), moments.index(gap.after_bar_ts))


def declared_grid(manifest: DatasetManifest, *, instrument_uid: str, interval: str) -> DeclaredGrid:
    """Развернуть покрытие манифеста в моменты свечей: объявленные разрывы обязаны объяснить ряд.

    Механика одна: интервал покрытия делится на позиции, разрывы вычитают свои позиции, а
    оставшиеся позиции становятся свечами ряда. Затем ряд сжимается обратно и сверяется с
    объявленным покрытием по **всем** полям (`DatasetRange.__eq__`). Именно эта обратимость и есть
    проверяемая формулировка остатка `ADR-086` п. 9.

    Отказывает `DeclaredGridError` с одной из причин `GRID_REFUSAL_REASONS`.
    """
    if not instrument_uid.strip():
        raise PlanSetupError("идентификатор инструмента прогона обязан быть непустой строкой")
    if not interval.strip():
        raise PlanSetupError("метка интервала обязана быть непустой строкой")
    key = (instrument_uid, interval)
    ranges = manifest.facts.ranges_of(key)
    if len(ranges) != 1:
        _refuse_grid(
            "coverage_range_absent",
            f"манифест {manifest.dataset_uid} содержит записей покрытия для пары"
            f" {key}: {len(ranges)}; объявленные пары:"
            f" {sorted(item.key for item in manifest.ranges)}",
        )
    coverage = ranges[0]
    gaps = tuple(sorted(manifest.facts.gaps_of(key), key=lambda item: item.before_bar_ts))
    span_positions = _coverage_positions(coverage)
    holes = _hole_positions(coverage, gaps)
    moments = tuple(
        coverage.first_bar_ts + position * coverage.interval_length
        for position in range(span_positions)
        if position not in holes
    )
    if len(moments) != coverage.rows:
        _refuse_grid(
            "row_count_diverged_from_grid",
            f"покрытие называет строк {coverage.rows}, а интервал покрытия и разрывы дают"
            f" {len(moments)} свечей (позиций {span_positions}, пропущенных {len(holes)})",
        )
    if moments[0] != coverage.first_bar_ts or moments[-1] != coverage.last_bar_ts:
        _refuse_grid(
            "row_count_diverged_from_grid",
            f"развёрнутый ряд кончается не теми свечами, чем объявленное покрытие:"
            f" {moments[0].isoformat()}..{moments[-1].isoformat()} против"
            f" {coverage.first_bar_ts.isoformat()}..{coverage.last_bar_ts.isoformat()}",
        )
    if (
        declared_range_of(
            moments[0],
            moments[-1],
            len(moments),
            instrument_uid=coverage.instrument_uid,
            interval=coverage.interval,
            interval_length=coverage.interval_length,
        )
        != coverage
    ):
        _refuse_grid(
            "row_count_diverged_from_grid",
            "развёрнутый ряд не совпал с объявленным покрытием по форме свечей",
        )
    gap_bars: list[tuple[int, int, DatasetGap]] = []
    for gap in gaps:
        bounds = _gap_bounds(gap, moments, coverage.interval_length)
        gap_bars.append((bounds[0], bounds[1], gap))
    return DeclaredGrid(
        instrument_uid=coverage.instrument_uid,
        interval=coverage.interval,
        interval_length=coverage.interval_length,
        span_positions=span_positions,
        moments=moments,
        gaps=gaps,
        gap_bars=tuple(gap_bars),
    )


def declared_range_of(
    first_bar_ts: datetime,
    last_bar_ts: datetime,
    rows: int,
    *,
    instrument_uid: str,
    interval: str,
    interval_length: timedelta,
) -> DatasetRange:
    """Обратное сжатие развёрнутого ряда в покрытие: той же грамматикой, что объявлена в манифесте.

    Отдельная точка нужна затем, чтобы **прямое** (из манифеста), **обратное** (из ряда) и
    описание отрезка читали один набор полей и **одну** конструкцию значения — тот же приём, что
    `.measure()` у `ADR-080` и `ADR-086`. Три похожих описания разошлись бы на порядке полей, а
    сверка `grid()` перестала бы отвечать за обратимость ряда (`ADR-088` п. 3). Число свечей
    передаётся, а не выводится из пары моментов: отрезок называет своё число свечей сам, и ровно
    поэтому обратное сжатие ряда сверяется с покрытием манифеста **полным значением**, а не
    границами.
    """
    return DatasetRange(
        instrument_uid=instrument_uid,
        interval=interval,
        interval_length=interval_length,
        first_bar_ts=first_bar_ts,
        last_bar_ts=last_bar_ts,
        rows=rows,
    )


def _coverage_positions(coverage: DatasetRange) -> int:
    """Сколько позиций интервала между крайними свечами покрытия (включая обе)."""
    span = coverage.last_bar_ts - coverage.first_bar_ts
    if coverage.rows == 1:
        if span != timedelta(0):
            _refuse_grid(
                "row_count_diverged_from_grid",
                f"покрытие называет одну свечу, а разброс моментов {span}",
            )
        return 1
    if span <= timedelta(0):
        _refuse_grid(
            "row_count_diverged_from_grid",
            f"последняя свеча {coverage.last_bar_ts.isoformat()} не позже первой"
            f" {coverage.first_bar_ts.isoformat()}",
        )
    if span % coverage.interval_length:
        _refuse_grid(
            "span_not_multiple_of_interval",
            f"разброс моментов покрытия {span} не кратен длительности интервала"
            f" {coverage.interval_length}: границы ряда названы вне сетки интервала",
        )
    return int(span // coverage.interval_length) + 1


def _hole_positions(coverage: DatasetRange, gaps: Sequence[DatasetGap]) -> frozenset[int]:
    """Позиции интервала, которые объявлены пропущенными; два разрыва не могут спорить за свечу."""
    holes: set[int] = set()
    claimed = 0
    for gap in gaps:
        if (gap.after_bar_ts - gap.before_bar_ts) % coverage.interval_length:
            _refuse_grid(
                "gap_step_diverged_from_moments",
                f"разрыв {gap.before_bar_ts.isoformat()}→{gap.after_bar_ts.isoformat()} стоит вне"
                f" сетки интервала {coverage.interval_length}",
            )
        offset = int((gap.before_bar_ts - coverage.first_bar_ts) // coverage.interval_length)
        for position in range(offset + 1, offset + gap.step_intervals):
            holes.add(position)
        claimed += gap.missing_bars
    if len(holes) != claimed:
        _refuse_grid(
            "gaps_overlap",
            f"разрывов объявлено {len(gaps)}, свечей в них {claimed}, а уникальных пропущенных"
            f" позиций {len(holes)}: два разрыва претендуют на одну и ту же свечу",
        )
    return frozenset(holes)


def _segment_label(role: str, value: object) -> str:
    """Подпись отрезка одной формой: номер окна или метка периода (`_SEGMENT_LABEL_FORMS`)."""
    if role == SEGMENT_ROLE_STRESS:
        return _SEGMENT_LABEL_FORMS[1].format(role=role, label=value)
    return _SEGMENT_LABEL_FORMS[0].format(role=role, index=value)


def _plan_points(
    axes: Sequence[GridAxis], *, method: str, sample_count: int | None, seed: int | None
) -> tuple[GridPoint, ...]:
    """Точки плана тем же носителем, что у оптимизатора: `grid_points`/`random_points`.

    Второй грамматики сетки слой не заводит: иначе «точки плана» и «точки, которые оптимизатор
    действительно переберёт», сошлись бы только по совпадению.
    """
    if method == "grid":
        return grid_points(axes)
    if sample_count is None:
        raise PlanSetupError(
            f"метод {method!r} обязан получать число точек выборки: план без него не знает,"
            " сколько прогонов планирует"
        )
    if seed is None:
        raise PlanSetupError(
            f"метод {method!r} обязан получать семя: план случайного выбора без семени невоспроизводим"
            " (`§13.3` п. 8)"
        )
    return random_points(axes, count=sample_count, seed=seed)


def _check_method(method: str, seed: int | None) -> None:
    """Метод и семя: то же правило, что держит `optimizer.SearchReport`, только до прогона."""
    if method not in SEARCH_METHODS:
        raise PlanSetupError(
            f"метод {method!r} вне перечня {SEARCH_METHODS} (написания ТЗ:"
            f" {sorted(METHOD_TZ_SPELLINGS.values())})"
        )
    if method == "random" and seed is None:
        raise PlanSetupError(
            "случайный выбор обязан получать семя: без семени два плана одного входа разошлись бы"
            " точками, а `§13.3` п. 8 требует, чтобы повторный прогон дал тот же результат"
        )
    if method == "grid" and seed is not None:
        raise PlanSetupError("сетка не принимает семя: у неё нет генератора, который нужно сеять")


def _check_axes(axes: Sequence[GridAxis]) -> int:
    """Оси обязаны быть и обязаны давать непустую сетку; возвращается размер всей сетки."""
    if not axes:
        raise PlanSetupError("план без осей сетки: точек нет, и предлагать нечего")
    whole = grid_points(axes)
    if not whole:
        raise PlanSetupError("сетка по осям пуста: ни одной конфигурации планировщик не видит")
    return len(whole)


def _check_budget(budget: SearchBudget, points: Sequence[GridPoint], whole_total: int) -> None:
    """Предпосылка бюджета `§11.3`: потолок читается до вызова оптимизатора, а не вместо него."""
    if whole_total > budget.max_grid_points:
        raise PlanBudgetError(
            f"вся сетка — {whole_total} точек при потолке `§11.3` {budget.max_grid_points}:"
            " `ADR-061` п. 6 запрещает усечение, поэтому план отказывает заранее"
        )
    if len(points) > budget.max_grid_points:
        raise PlanBudgetError(
            f"в план взято {len(points)} точек при потолке `§11.3` {budget.max_grid_points}"
        )


def _check_periods(periods: Sequence[StressPeriod]) -> None:
    """Не меньше `MIN_STRESS_PERIODS`, метки уникальны и без разделителей меток отрезков."""
    if len(periods) < MIN_STRESS_PERIODS:
        raise PlanStressError(
            f"стресс-периодов {len(periods)}, а `TZ` §11.3 требует не меньше"
            f" {MIN_STRESS_PERIODS} (то же число читает `optimizer.MIN_STRESS_PERIODS`)"
        )
    labels: list[str] = []
    for period in periods:
        _require_plain_label(period.label, f"метка стресс-периода {period.label!r}")
        if period.until <= period.since:
            raise PlanStressError(
                f"стресс-период {period.label!r}: конец"
                f" {period.until.isoformat()} не позже начала {period.since.isoformat()}"
            )
        labels.append(period.label)
    if len(labels) != len(set(labels)):
        raise PlanStressError(f"метки стресс-периодов повторяются: {labels}")


def plan_runs(
    manifest: DatasetManifest,
    *,
    plan_id: str,
    instrument_uid: str,
    interval: str,
    method: str,
    axes: Sequence[GridAxis],
    objective: ObjectiveSpec,
    budget: SearchBudget,
    periods: Sequence[StressPeriod],
    windows: int,
    train_bars: int,
    test_bars: int,
    sample_count: int | None = None,
    seed: int | None = None,
    scheme: str = SPLIT_SCHEME_SHIFT_FORWARD,
) -> RunPlan:
    """Составить план прогонов поверх манифеста датасета, разделения ряда и бюджетов `§11.3`.

    Порядок тот же, что у поиска: развёрнутый ряд → разделение ряда → точки → отрезки окон →
    отрезки стресс-периодов → сводка. Порядок не косметический: разделение ряда требует длину ряда
    **из манифеста**, а не от вызывающего слоя, и потому `§11.3` «ряд короче блоков» превращается в
    проверяемое утверждение о датасете, а не в намерение оператора.

    Ни одного прогона этот вызов не исполняет: порта стратегии и порта модели исполнения здесь нет
    намеренно (`ADR-088` п. 9), чтобы план нельзя было принять за результат.
    """
    _require_plain_label(plan_id, "подпись плана")
    _check_method(method, seed)
    _check_periods(periods)
    whole_total = _check_axes(axes)
    grid = declared_grid(manifest, instrument_uid=instrument_uid, interval=interval)
    split = walk_forward_split(
        grid.rows,
        windows=windows,
        train_bars=train_bars,
        test_bars=test_bars,
        scheme=scheme,
    )
    points = _plan_points(axes, method=method, sample_count=sample_count, seed=seed)
    _check_budget(budget, points, whole_total)
    segments: list[PlannedSegment] = []
    for window in split.windows:
        for role in WINDOW_ROLES:
            start, stop = (
                (window.train_start, window.train_stop)
                if role == ROLE_IN_SAMPLE
                else (window.test_start, window.test_stop)
            )
            segments.append(
                grid.segment(
                    start,
                    stop,
                    role=role,
                    window_index=window.index,
                    label=_segment_label(role, window.index),
                )
            )
    stress_segments: list[PlannedSegment] = []
    outside: list[str] = []
    for period in periods:
        if grid.period_clipped(period):
            outside.append(period.label)
        stress_segments.append(
            grid.period_segment(period, label=_segment_label(SEGMENT_ROLE_STRESS, period.label))
        )
    return RunPlan(
        plan_id=plan_id,
        dataset_uid=manifest.dataset_uid,
        dataset_rows_sha256=manifest.rows_sha256,
        instrument_uid=grid.instrument_uid,
        interval=grid.interval,
        interval_length=grid.interval_length,
        grid=grid,
        method=method,
        seed=seed,
        axes=tuple(axes),
        points=points,
        objective=objective,
        budget=budget,
        budget_use=PlanBudgetUse(
            contour=budget.contour,
            max_grid_points=budget.max_grid_points,
            grid_points_total=whole_total,
            points_planned=len(points),
            time_limit_minutes=budget.time_limit_minutes,
            workers_allowed=budget.workers_limit,
            workers_planned=LAYER_CONCURRENCY,
            time_note=PLAN_TIME_NOTE,
            memory_note=MEMORY_BUDGET_NOTE,
        ),
        split=split,
        segments=tuple(segments),
        stress_segments=tuple(stress_segments),
        periods=tuple(periods),
        periods_outside_coverage=tuple(outside),
        runs_per_point=_runs_per_point(split),
        runs_planned=_runs_per_point(split) * len(points) + len(stress_segments),
        uncovered_trailing_bars=split.uncovered_trailing_bars,
    )
