"""`warnings.py` — четыре кода предупреждений `TZ` §11.4, посчитанные по следу прогона.

Срез `T-506` `R1` (оффлайн-половина задачи `T-506`, оформление — **`ADR-062`**): `§11.4` требует,
чтобы карточка прогона показывала предупреждения `FRAGILE`, `GAPS_IN_DATA`, `FORCED_EXITS` и
`LOOKAHEAD_DISABLED`, а `REQ-backtest-03` запрещает использовать прогон как основание для запуска
в `production`, пока предупреждения не закрыты. Страницы, носителя прогонов и подтверждения
оператора с записью в журнал здесь **нет** — это половина `T-506` без ответа заказчика о носителе
значения (`docs/HANDOFF.md §4`, позиция среза `T-504` `R1`). Здесь лежит только то, что посчитано
по готовому следу и по уже вынесенным вердиктам и что UI обязан напечатать без своей копии правил.

Что закреплено модулем:

1. **Коды замкнуты и прочитаны из ТЗ, а не пересказаны.** `WARNING_CODES` — ровно четыре написания
   `§11.4`, в порядке строки ТЗ; контракт читает перечень из текста `§11.4` в обе стороны
   (`tests/contract/test_backtest_engine_contract.py`). Пропажа кода из перечня ТЗ, новый код «от
   слоя» и перестановка порядка красят CI. Основание на каждый код — `WARNING_TZ_BASES`.

2. **Отсутствие замера не бывает «предупреждений нет».** У каждого кода три исхода: `raised`,
   `clear`, `unmeasured`. `unmeasured` обязан быть назван причиной из закрытого перечня, причём
   причина `FRAGILE` **переносится** из вердикта оптимизатора
   (`packages.backtest.optimizer.STABILITY_UNMEASURED_REASONS`), а не изобретается здесь (приём
   `ADR-036`/`ADR-034`: «недоделанный замер» не выглядит зелёным). `clear` не бывает с причиной,
   `raised` не бывает с причиной и не бывает без числа, если у кода есть единица измерения.

3. **`FRAGILE` — следствие вердикта `overfit`, а не второе правило.** Слою оптимизатора код не
   нужен: он выдаёт вердикт словом `§11.3` (`ADR-061` п. 7). Здесь вердикт переводится в код UI:
   `overfit` → `raised`, `stable` → `clear`, `unmeasured` → `unmeasured` с теми же причинами.
   Второго порога устойчивости в модуле нет и быть не может: `MAX_NEIGHBOUR_DIFFERENCE_PERCENT`
   живёт в оптимизаторе (`ADR-061` п. 8).

4. **`FORCED_EXITS` считается по пометке, а не по «похожести».** Это ровно `FORCED_EXIT_MARKER`
   (`ADR-057` п. 5, `ADR-059` п. 6): движок пишет её в `AppliedForcedExit.marker`. Пометка-синоним
   — отказ слоя, а не «ноль выходов»: молча проигнорированная пометка и есть тот способ, каким
   предупреждение теряется.

5. **`LOOKAHEAD_DISABLED` проясняет разрыв «запрошено → исполнено».** Движок режим
   `bar_close_assumption` отвергает (`ADR-057` п. 5), поэтому в готовом прогоне исполненный режим
   всегда `closed_bars_only`. Предупреждение возникает, когда вызывающий слой **запрашивал**
   запрещённый режим и после отказа перезапустил прогон: оператор обязан увидеть, что сделки
   посчитаны не по тому сценарию, который он просил. Если запрошенный режим не назван —
   `unmeasured`, а не «не запрашивали».

6. **`GAPS_IN_DATA` в этом срезе не измерим и не притворяется измеримым.** Ряд и длительность
   интервала дают геометрию: число разрывов, подразумевающиеся пропущенные бары и наибольший шаг.
   Отличить выходной день и биржевой праздник от потерянной свечи без носителя торговых сессий
   нельзя (`T-205`; носитель ряда и манифеста — `T-501`), поэтому код получает `unmeasured` с
   причиной, а числа печатаются рядом. Вердикт `clear` этому коду запрещён контрактом: слой не
   вправе утверждать, что ряд полон. Тот же приём, что у реестра `ADR-039`: отсутствие источника
   называется отсутствием источника, а не нулём и не «измерено».

7. **Гейт `REQ-backtest-03` — три исхода, а не кнопка.** `blocked_by_warnings` (есть поднятое),
   `warnings_unmeasured` (поднятых нет, но что-то не измерено — прогон нельзя назвать «без
   предупреждений») и `no_warnings_raised` (все четыре кода измерены и чисты). Подтверждение
   оператора, запись в `audit_log` и само состояние «предупреждение закрыто» слоем не
   представляются. Имя журнала для такого события названо срезом документов `ADR-113` (пометка
   к редакции 1.0 `§8.7`), и оно внесено в закрытый реестр `AUDIT_ACTIONS`; писателя у него нет,
   а у отчёта слоя нет ни поля состояния закрытия, ни глагола закрытия — это держит контракт
   `ADR-062`, а не молчание.

Чего здесь сознательно нет (границы, а не недоделка): страницы `apps/web/routes/backtests.py`,
графика эквити и таблицы сделок (`§11.4` — UI-половина), хранения прогонов и предупреждений
(ревизий Alembic срез не заводил: голова `0008`, слоты `0009`/`0010` забронированы `ADR-051`),
метрик метрологии и журнала (`ADR-039`, `ADR-025`), правил модели исполнения (`ADR-059` —
`warnings.py` входит в слой без правил) и формул показателей (`ADR-060`: второй расчёт метрик
начинается ровно с того, что в него заглянули).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import Decimal
from types import MappingProxyType
from typing import Final

from packages.backtest.engine import BacktestRun
from packages.backtest.optimizer import (
    STABILITY_OVERFIT,
    STABILITY_STABLE,
    STABILITY_UNMEASURED,
    STABILITY_UNMEASURED_REASONS,
    StabilityOutcome,
)
from packages.backtest.phases import (
    EVENT_PHASES,
    FORCED_EXIT_MARKER,
    LOOKAHEAD_MODES,
    M1_ALLOWED_LOOKAHEAD_MODES,
    BacktestSetupError,
)
from packages.indicators import Candle

# --- коды `TZ` §11.4 ---------------------------------------------------------------------

#: Порядок и написания — из строки `§11.4` «предупреждения (`FRAGILE`, `GAPS_IN_DATA`,
#: `FORCED_EXITS`, `LOOKAHEAD_DISABLED`)». Контракт сверяет и множество, и порядок с текстом ТЗ:
#: перестановка красная, потому что порядок перечня ТЗ — то, что увидит оператор в карточке.
WARNING_FRAGILE: Final = "FRAGILE"
WARNING_GAPS_IN_DATA: Final = "GAPS_IN_DATA"
WARNING_FORCED_EXITS: Final = "FORCED_EXITS"
WARNING_LOOKAHEAD_DISABLED: Final = "LOOKAHEAD_DISABLED"

WARNING_CODES: Final[tuple[str, ...]] = (
    WARNING_FRAGILE,
    WARNING_GAPS_IN_DATA,
    WARNING_FORCED_EXITS,
    WARNING_LOOKAHEAD_DISABLED,
)

#: Коды, которые в этом срезе невозможно измерить носителями репозитория. Запись живая:
#: `WarningReport.__post_init__` не даёт коду из этого перечня иметь исход `clear`, поэтому
#: «ряд полон» нельзя ни получить из `gaps_warning`, ни собрать руками в отчёте. Когда носитель
#: торговых сессий появится (`T-205`), запись обязана быть снята **в том же** срезе, что заводит
#: измерение, иначе контракт `ADR-062` красит CI с обеих сторон.
WARNING_UNMEASURABLE_CODES: Final[tuple[str, ...]] = (WARNING_GAPS_IN_DATA,)

#: Основание на каждый код — строка ТЗ, а не пересказ: пропажа основания красна так же, как
#: пропажа самого кода (приём `SEARCH_OWN_NUMBER_NAMES` из `ADR-061` п. 8).
WARNING_TZ_BASES: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        WARNING_FRAGILE: (
            "`§11.3` + `§11.4`: соседние точки сетки отличаются больше чем на 30 % — «иначе"
            " параметры считаются переобученными, UI помечает такой прогон `FRAGILE`»"
        ),
        WARNING_GAPS_IN_DATA: (
            "`§11.4` + `REQ-backtest-01`: полнота истории относится к манифесту датасета,"
            " карточка обязана показать предупреждение о разрывах"
        ),
        WARNING_FORCED_EXITS: (
            "`§11.4` + `§11.2`: движок закрывает позицию при делистинге «с пометкой"
            " `forced_exit`», карточка обязана показать предупреждение о принудительных выходах"
        ),
        WARNING_LOOKAHEAD_DISABLED: (
            "`§11.4` + `§11.2`: режим `bar_close_assumption` «запрещён для стратегий M1» —"
            " прогон, где допущение было выключено, обязан быть помечен"
        ),
    }
)

#: Постоянная плашка `§11.4`. Слои не рисуют страницу, но обязаны держать **эту** формулировку:
#: UI не вправе переформулировать отказ от гарантии, а контракт читает её из текста ТЗ.
WARNING_DISCLAIMER: Final = (
    "результат проверки на истории не гарантирует результат в реальной торговле"
)

# --- исход кода -------------------------------------------------------------------------

WARNING_RAISED: Final = "raised"
WARNING_CLEAR: Final = "clear"
WARNING_UNMEASURED: Final = "unmeasured"
WARNING_VERDICTS: Final[tuple[str, ...]] = (WARNING_RAISED, WARNING_CLEAR, WARNING_UNMEASURED)

#: Закрытый перечень причин `unmeasured`. Первые три — про то, чего не принёс вызывающий слой,
#: четвёртая — про отсутствующий носитель торговых сессий. Причины `FRAGILE` не изобретаются:
#: они переносятся из вердикта оптимизатора, чтобы оператор читал одно и то же слово и в отчёте
#: поиска, и в карточке предупреждений. Размытых имен («NOT_MEASURED», «NONE», «UNKNOWN») перечень
#: не содержит — та же проба, что у `STABILITY_UNMEASURED_REASONS` (`ADR-061` п. 7).
WARNING_REASON_NO_TRACES: Final = "RUN_TRACES_NOT_PROVIDED"
WARNING_REASON_MODE_NOT_REPORTED: Final = "REQUESTED_LOOKAHEAD_MODE_NOT_REPORTED"
WARNING_REASON_POINT_NOT_REPORTED: Final = "PARAMETER_POINT_NOT_REPORTED"
WARNING_REASON_SESSION_CARRIER_ABSENT: Final = "TRADING_SESSION_CARRIER_ABSENT"

WARNING_UNMEASURED_REASONS: Final[frozenset[str]] = (
    frozenset(
        {
            WARNING_REASON_NO_TRACES,
            WARNING_REASON_MODE_NOT_REPORTED,
            WARNING_REASON_POINT_NOT_REPORTED,
            WARNING_REASON_SESSION_CARRIER_ABSENT,
        }
    )
    | STABILITY_UNMEASURED_REASONS
)

#: Единица измеренного числа у каждого кода. `None` у `LOOKAHEAD_DISABLED` намеренна: у этого
#: кода нет числа — есть пара «запрошено → исполнено», и подставлять под неё единицу означало бы
#: изобретать показатель, которого `§11.2` не знает. Правка единицы красит контракт: единица
#: держится литералом контракта, как у метрик (`ADR-060` п. 3).
WARNING_MEASURED_UNITS: Final[MappingProxyType[str, str | None]] = MappingProxyType(
    {
        WARNING_FRAGILE: "percent",
        WARNING_GAPS_IN_DATA: "missing_bars",
        WARNING_FORCED_EXITS: "count",
        WARNING_LOOKAHEAD_DISABLED: None,
    }
)

# --- гейт `REQ-backtest-03` ---------------------------------------------------------------

PRODUCTION_USE_BLOCKED: Final = "blocked_by_warnings"
PRODUCTION_USE_UNMEASURED: Final = "warnings_unmeasured"
PRODUCTION_USE_CLEAN: Final = "no_warnings_raised"
PRODUCTION_USE_VERDICTS: Final[tuple[str, ...]] = (
    PRODUCTION_USE_BLOCKED,
    PRODUCTION_USE_UNMEASURED,
    PRODUCTION_USE_CLEAN,
)

#: Что гейт **не** решает. Слой не знает ни подтверждения оператора, ни состояния «предупреждение
#: закрыто»: имя журнала для такого подтверждения назвал срез документов `ADR-113` (пометка к
#: редакции 1.0 `§8.7`), но писателя, состояния и носителя подтверждения у слоя нет — закрытый
#: реестр держит `ADR-025`, а состав отчёта держит `ADR-062`. Строка напечатана текстом, а не
#: подставлена поведением: `no_warnings_raised` — это «поднятых нет», а не «оператор подтвердил».
PRODUCTION_USE_BOUNDARY: Final = (
    "слой считает предупреждения и не закрывает их: подтверждение оператора с записью в журнале"
    " — половина `T-506`; имя журнала назвал срез `ADR-113` (пометка к редакции 1.0 `§8.7`),"
    " состояния закрытия и носителя подтверждения у слоя нет"
)


class WarningSetupError(BacktestSetupError):
    """Отказ слоя предупреждений: вход нельзя посчитать так, чтобы числа остались числами.

    Отказ отличается от `unmeasured` намеренно: `unmeasured` — это «значения нет, и это названо»,
    а отказ — «принесённый набор противоречив», поэтому его нельзя напечатать в карточке строкой
    о предупреждении.
    """


# --- геометрия ряда ---------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RowGeometry:
    """Геометрия ряда: числа, которые стоят рядом с кодом о разрывах.

    `holes` — сколько раз соседние свечи стоят дальше, чем на один интервал; `missing_bars` —
    сколько баров подразумевается в этих разрывах при равномерной сетке; `largest_step_multiple` —
    во сколько интервалов вырос наибольший шаг. Ни одно из этих чисел не утверждает, что ряд полон
    или пуст: классифицировать разрыв можно только носителем торговых сессий (`T-205`).
    """

    bars: int
    first_bar_ts: datetime
    last_bar_ts: datetime
    interval_length: timedelta
    holes: int
    missing_bars: int
    largest_step_multiple: int

    def __post_init__(self) -> None:
        if self.bars < 1:
            raise WarningSetupError("геометрия пустого ряда не печатается")
        if self.last_bar_ts <= self.first_bar_ts and self.bars > 1:
            raise WarningSetupError("геометрия: границы ряда перевёрнуты")
        if self.interval_length <= timedelta(0):
            raise WarningSetupError(
                f"длительность интервала обязана быть положительной, получено {self.interval_length}"
            )
        for name in ("holes", "missing_bars", "largest_step_multiple"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise WarningSetupError(
                    f"`{name}` обязано быть целым неотрицательным числом, получено {value!r}"
                )
        if self.holes == 0 and self.missing_bars != 0:
            raise WarningSetupError(
                "пропуски без разрывов: `missing_bars` при нулевом `holes` противоречит геометрии"
            )


@dataclass(frozen=True, slots=True)
class WarningItem:
    """Один код: исход, число с единицей, причины и строка для карточки.

    `detail` — deterministic-строка: её напечатает UI, и она обязана называть те же числа, что и
    поля предмета, а не пересказывать их на глаз.
    """

    code: str
    verdict: str
    measured: Decimal | None
    unit: str | None
    reasons: tuple[str, ...]
    detail: str

    def __post_init__(self) -> None:
        if self.code not in WARNING_CODES:
            raise WarningSetupError(f"код {self.code!r} вне перечня `§11.4` {WARNING_CODES}")
        if self.verdict not in WARNING_VERDICTS:
            raise WarningSetupError(
                f"{self.code}: исход {self.verdict!r} вне перечня {WARNING_VERDICTS}"
            )
        expected_unit = WARNING_MEASURED_UNITS[self.code]
        if expected_unit is None:
            if self.measured is not None or self.unit is not None:
                raise WarningSetupError(
                    f"{self.code}: у этого кода нет измеренного числа, а подставлено"
                    f" {self.measured!r} с единицей {self.unit!r}"
                )
        elif self.measured is not None and self.unit != expected_unit:
            raise WarningSetupError(
                f"{self.code}: единица {self.unit!r} не равна закреплённой {expected_unit!r}"
            )
        if self.verdict == WARNING_CLEAR and self.reasons:
            raise WarningSetupError(f"{self.code}: `clear` не бывает с причиной: {self.reasons}")
        if self.verdict == WARNING_RAISED and self.reasons:
            raise WarningSetupError(
                f"{self.code}: поднятое предупреждение не нуждается в причине: {self.reasons}"
            )
        if self.verdict == WARNING_UNMEASURED:
            if not self.reasons:
                raise WarningSetupError(f"{self.code}: `unmeasured` без причины")
            unknown = sorted(set(self.reasons) - WARNING_UNMEASURED_REASONS)
            if unknown:
                raise WarningSetupError(
                    f"{self.code}: причины {unknown} вне закрытого перечня причин"
                )
        if self.verdict == WARNING_RAISED and expected_unit is not None:
            if self.measured is None:
                raise WarningSetupError(
                    f"{self.code}: поднятое предупреждение без числа при единице {expected_unit!r}"
                )
            if not self.measured.is_finite() or self.measured <= 0:
                raise WarningSetupError(
                    f"{self.code}: поднятое предупреждение обязано называть положительное число,"
                    f" получено {self.measured}"
                )
        if not self.detail.strip():
            raise WarningSetupError(f"{self.code}: пустая строка для карточки")


@dataclass(frozen=True, slots=True)
class WarningReport:
    """Итог: по одному исходу на каждый код `§11.4`, гейт `REQ-backtest-03` и плашка.

    Порядок `items` — порядок перечня ТЗ, а не алфавит: карточка обязана показывать предупреждения
    в том же порядке, в котором их называет `§11.4`.
    """

    items: tuple[WarningItem, ...]
    production_use: str
    row_geometry: RowGeometry
    boundary: str

    def __post_init__(self) -> None:
        codes = tuple(item.code for item in self.items)
        if codes != WARNING_CODES:
            raise WarningSetupError(
                f"набор кодов разошёлся с перечнем `§11.4`: {codes}, ожидалось {WARNING_CODES}"
            )
        if self.production_use not in PRODUCTION_USE_VERDICTS:
            raise WarningSetupError(
                f"вердикт допуска {self.production_use!r} вне перечня {PRODUCTION_USE_VERDICTS}"
            )
        raised = tuple(item.code for item in self.items if item.verdict == WARNING_RAISED)
        unmeasured = tuple(item.code for item in self.items if item.verdict == WARNING_UNMEASURED)
        fake_clear = tuple(
            item.code
            for item in self.items
            if item.code in WARNING_UNMEASURABLE_CODES and item.verdict == WARNING_CLEAR
        )
        if fake_clear:
            raise WarningSetupError(
                f"коды {fake_clear} в этом срезе не измеримы и не могут быть сняты:"
                " «ряда хватит» нельзя ни посчитать, ни собрать руками"
            )
        if raised:
            expected = PRODUCTION_USE_BLOCKED
        elif unmeasured:
            expected = PRODUCTION_USE_UNMEASURED
        else:
            expected = PRODUCTION_USE_CLEAN
        if self.production_use != expected:
            raise WarningSetupError(
                f"вердикт допуска {self.production_use!r} не следует из исходов кодов:"
                f" поднятые {raised}, не измерено {unmeasured}, ожидалось {expected!r}"
            )
        if self.boundary != PRODUCTION_USE_BOUNDARY:
            raise WarningSetupError(
                "граница допуска не обязана переписываться: слой не закрывает предупреждения"
            )

    @property
    def raised_codes(self) -> tuple[str, ...]:
        """Коды, поднятые по следу: они и блокируют допуск по `REQ-backtest-03`."""
        return tuple(item.code for item in self.items if item.verdict == WARNING_RAISED)

    @property
    def unmeasured_codes(self) -> tuple[str, ...]:
        """Коды, которые не удалось измерить: прогон нельзя назвать «без предупреждений»."""
        return tuple(item.code for item in self.items if item.verdict == WARNING_UNMEASURED)

    def item(self, code: str) -> WarningItem:
        if code not in WARNING_CODES:
            raise WarningSetupError(f"код {code!r} вне перечня `§11.4` {WARNING_CODES}")
        return next(item for item in self.items if item.code == code)


# --- мост «вердикт оптимизатора → код» ---------------------------------------------------


def stability_warning(stability: StabilityOutcome | None) -> WarningItem:
    """`FRAGILE` как следствие вердикта `§11.3`, а не второе правило устойчивости.

    Порога здесь нет: `MAX_NEIGHBOUR_DIFFERENCE_PERCENT` и отклонение считает оптимизатор
    (`ADR-061` п. 8). `overfit` поднимает код, `stable` его снимает, `unmeasured` остаётся
    не измеренным с **теми же** причинами, что напечатаны в отчёте поиска.
    """
    if stability is None:
        return WarningItem(
            code=WARNING_FRAGILE,
            verdict=WARNING_UNMEASURED,
            measured=None,
            unit=None,
            reasons=(WARNING_REASON_POINT_NOT_REPORTED,),
            detail=(
                "`FRAGILE`: правило устойчивости не применялось — прогону не сопоставлена точка"
                " поиска, поднятых предупреждений не предполагается"
            ),
        )
    if stability.state == STABILITY_OVERFIT:
        if stability.max_difference_percent is None:
            raise WarningSetupError(
                "вердикт `overfit` без измеренного отклонения: код нельзя посчитать числом"
            )
        return WarningItem(
            code=WARNING_FRAGILE,
            verdict=WARNING_RAISED,
            measured=stability.max_difference_percent,
            unit=WARNING_MEASURED_UNITS[WARNING_FRAGILE],
            reasons=(),
            detail=(
                "`FRAGILE`: соседние точки сетки расходятся на"
                f" {stability.max_difference_percent} % при правиле"
                f" {stability.limit_percent} % — параметры считаются переобученными"
            ),
        )
    if stability.state == STABILITY_STABLE:
        if stability.max_difference_percent is None:
            raise WarningSetupError("вердикт `stable` без измеренного отклонения")
        return WarningItem(
            code=WARNING_FRAGILE,
            verdict=WARNING_CLEAR,
            measured=stability.max_difference_percent,
            unit=WARNING_MEASURED_UNITS[WARNING_FRAGILE],
            reasons=(),
            detail=(
                "`FRAGILE` не поднят: наибольшее расхождение соседних точек —"
                f" {stability.max_difference_percent} % при правиле {stability.limit_percent} %"
            ),
        )
    if stability.state != STABILITY_UNMEASURED:
        raise WarningSetupError(
            f"состояние устойчивости {stability.state!r} вне перечня оптимизатора"
        )
    if not stability.reasons:
        raise WarningSetupError(
            "`unmeasured` вердикт без причины: слой не вправе называть причину сам"
        )
    return WarningItem(
        code=WARNING_FRAGILE,
        verdict=WARNING_UNMEASURED,
        measured=stability.max_difference_percent,
        unit=(
            WARNING_MEASURED_UNITS[WARNING_FRAGILE]
            if stability.max_difference_percent is not None
            else None
        ),
        reasons=stability.reasons,
        detail=(
            "`FRAGILE` не измерен: правило устойчивости не отработало ("
            + ", ".join(stability.reasons)
            + "); неизмеренное не считается устойчивым"
        ),
    )


# --- счётчики по следу -------------------------------------------------------------------


def forced_exit_warning(runs: Sequence[BacktestRun]) -> WarningItem:
    """`FORCED_EXITS` — число строк с пометкой `forced_exit` во всех принесённых прогонах.

    Считается именно пометка, а не «похожесть на выход»: `§11.2` требует, чтобы движок закрывал
    позицию при делистинге с этой пометкой (`ADR-057` п. 5), и по ней же код ищется. Прогон без
    строк следа — не «ноль выходов», а `unmeasured`: «не принесли след» и «выходов не было» —
    разные утверждения.
    """
    if not runs:
        return WarningItem(
            code=WARNING_FORCED_EXITS,
            verdict=WARNING_UNMEASURED,
            measured=None,
            unit=None,
            reasons=(WARNING_REASON_NO_TRACES,),
            detail=(
                "`FORCED_EXITS`: следы прогонов не принесены, поэтому число принудительных"
                " выходов неизвестно; «не принесли» не равно «выходов не было»"
            ),
        )
    total = 0
    for run in runs:
        for exit_ in run.forced_exits:
            if exit_.marker != FORCED_EXIT_MARKER:
                raise WarningSetupError(
                    f"прогон {run.uid}: пометка {exit_.marker!r} не равна `forced_exit` —"
                    " синоним спрятал бы предупреждение `§11.4`, а не отразил его"
                )
            total += 1
    count = Decimal(total)
    if total == 0:
        return WarningItem(
            code=WARNING_FORCED_EXITS,
            verdict=WARNING_CLEAR,
            measured=count,
            unit=WARNING_MEASURED_UNITS[WARNING_FORCED_EXITS],
            reasons=(),
            detail=(f"`FORCED_EXITS` не поднят: прогонов {len(runs)}, строк `forced_exit` — 0"),
        )
    return WarningItem(
        code=WARNING_FORCED_EXITS,
        verdict=WARNING_RAISED,
        measured=count,
        unit=WARNING_MEASURED_UNITS[WARNING_FORCED_EXITS],
        reasons=(),
        detail=(
            f"`FORCED_EXITS`: {total} принудительных выхода пометкой `{FORCED_EXIT_MARKER}`"
            f" в {len(runs)} прогоне(ах) — позиция закрыта не решением стратегии"
        ),
    )


def look_ahead_warning(
    runs: Sequence[BacktestRun], *, requested_look_ahead_mode: str | None
) -> WarningItem:
    """`LOOKAHEAD_DISABLED` — разрыв между запрошенным и исполненным режимом.

    Исполненный режим читается из прогона (`BacktestRun.look_ahead_mode`), запрошенный знает только
    вызывающий слой: у `run_bars` запрещённый `bar_close_assumption` отвергается отказом
    (`ADR-057` п. 5), поэтому прогон «с выключенным допущением» существует ровно как повторный
    запуск после отказа. Назначить этот случай «чистым» означало бы напечатать оператору сделки,
    полученные не по тому сценарию, который он просил.
    """
    if requested_look_ahead_mode is not None and requested_look_ahead_mode not in LOOKAHEAD_MODES:
        raise WarningSetupError(
            f"запрошенный режим {requested_look_ahead_mode!r} вне перечня"
            f" {sorted(LOOKAHEAD_MODES)}: опечатка в имени не должна читаться ни как «чисто»,"
            " ни как «выключено»"
        )
    if not runs:
        return WarningItem(
            code=WARNING_LOOKAHEAD_DISABLED,
            verdict=WARNING_UNMEASURED,
            measured=None,
            unit=None,
            reasons=(WARNING_REASON_NO_TRACES,),
            detail=(
                "`LOOKAHEAD_DISABLED`: следов прогонов нет, поэтому исполненный режим неизвестен"
            ),
        )
    applied = {run.look_ahead_mode for run in runs}
    if len(applied) > 1:
        raise WarningSetupError(
            f"принесены прогоны в разных режимах: {sorted(applied)} — у предупреждения нет"
            " ответа «какой из прогонов»"
        )
    mode = applied.pop()
    if mode not in M1_ALLOWED_LOOKAHEAD_MODES:
        raise WarningSetupError(
            f"прогон в режиме {mode!r} вне разрешённого для стратегий M1"
            f" {M1_ALLOWED_LOOKAHEAD_MODES}: движок такой прогон не исполняет, а предупреждение"
            " о «выключенном» допущении рисовало бы несуществующий прогон"
        )
    if requested_look_ahead_mode is None:
        return WarningItem(
            code=WARNING_LOOKAHEAD_DISABLED,
            verdict=WARNING_UNMEASURED,
            measured=None,
            unit=None,
            reasons=(WARNING_REASON_MODE_NOT_REPORTED,),
            detail=(
                f"`LOOKAHEAD_DISABLED`: исполнен режим `{mode}`, а какой режим запрашивался —"
                " вызывающий слой не назвал; «не назвали» не равно «не запрашивали допущение»"
            ),
        )
    if requested_look_ahead_mode == mode:
        return WarningItem(
            code=WARNING_LOOKAHEAD_DISABLED,
            verdict=WARNING_CLEAR,
            measured=None,
            unit=None,
            reasons=(),
            detail=(f"`LOOKAHEAD_DISABLED` не поднят: запрос и прогон совпадают (`{mode}`)"),
        )
    return WarningItem(
        code=WARNING_LOOKAHEAD_DISABLED,
        verdict=WARNING_RAISED,
        measured=None,
        unit=None,
        reasons=(),
        detail=(
            f"`LOOKAHEAD_DISABLED`: запрашивался режим `{requested_look_ahead_mode}`, запрещённый"
            f" для стратегий M1, прогон исполнен в `{mode}` — числа посчитаны не по запрошенному"
            " сценарию"
        ),
    )


def gaps_warning(geometry: RowGeometry) -> WarningItem:
    """`GAPS_IN_DATA`: геометрия ряда измерена, классификация разрывов — нет.

    Разрыв в один и в три интервала выглядит одинаково для выходного дня и для потерянной свечи:
    различает их только носитель торговых сессий (`T-205`), а носитель ряда и манифеста — половина
    `T-501`. Поэтому код остаётся не измеренным с названной причиной, а числа печатаются: «ряд
    короче, чем равномерная сетка» — факт, «в истории пропуски» — вывод, которого слой не делает.
    """
    return WarningItem(
        code=WARNING_GAPS_IN_DATA,
        verdict=WARNING_UNMEASURED,
        measured=Decimal(geometry.missing_bars),
        unit=WARNING_MEASURED_UNITS[WARNING_GAPS_IN_DATA],
        reasons=(WARNING_REASON_SESSION_CARRIER_ABSENT,),
        detail=(
            f"`GAPS_IN_DATA`: свечей {geometry.bars}, разрывов {geometry.holes}, подразумеваемых"
            f" пропущенных баров {geometry.missing_bars}, наибольший шаг —"
            f" {geometry.largest_step_multiple} интервала(ов); выходной день и потерянная свеча"
            " различаются только носителем торговых сессий (`T-205`), поэтому предупреждение"
            " не измерено"
        ),
    )


# --- геометрия по ряду -------------------------------------------------------------------


def row_geometry(rows: Sequence[Candle], *, interval_length: timedelta) -> RowGeometry:
    """Геометрия ряда по свечам и длительности интервала: разрывы считаются по `ts`.

    Ряд обязан быть строго возрастающим по `ts`: неубывающий ряд считается дефектом загрузки ещё
    в датасете (`T-501`, приём `DatasetFacts`), а здесь отказ, потому что «число разрывов»
    на перевёркнутом ряду было бы числом без смысла.
    """
    if interval_length <= timedelta(0):
        raise WarningSetupError(
            f"длительность интервала обязана быть положительной, получено {interval_length}"
        )
    if not rows:
        raise WarningSetupError("пустой ряд: геометрию ряда напечатать нечем")
    moments = [row.ts for row in rows]
    for index in range(1, len(moments)):
        if moments[index] <= moments[index - 1]:
            raise WarningSetupError(
                f"ряд не возрастает по `ts`: свеча {index} ({moments[index]}) стоит не позже"
                f" свечи {index - 1} ({moments[index - 1]})"
            )
    steps = [moments[index] - moments[index - 1] for index in range(1, len(moments))]
    holes = 0
    missing = 0
    largest = 0
    for step in steps:
        if step > interval_length:
            holes += 1
            missing += step // interval_length - 1
            if step // interval_length > largest:
                largest = step // interval_length
    return RowGeometry(
        bars=len(moments),
        first_bar_ts=moments[0],
        last_bar_ts=moments[-1],
        interval_length=interval_length,
        holes=holes,
        missing_bars=int(missing),
        largest_step_multiple=int(largest),
    )


# --- вход слоя ---------------------------------------------------------------------------


def evaluate_warnings(
    rows: Sequence[Candle],
    *,
    interval_length: timedelta,
    runs: Sequence[BacktestRun] = (),
    stability: StabilityOutcome | None = None,
    requested_look_ahead_mode: str | None = None,
) -> WarningReport:
    """Посчитать все четыре кода `§11.4` по ряду и следу прогонов — без страницы и без хранения.

    `rows` — тот ряд, по которому игрались прогоны (для поиска — полный ряд датасета); `runs` —
    готовые итоги `run_bars` (для поиска — прогоны, которые вызывающий слой сохранил в памяти:
    оптимизатор следа не держит, `ADR-061` п. 4). `stability` — вердикт точки поиска, из которого
    рождается `FRAGILE`; `requested_look_ahead_mode` — что запрашивал вызывающий слой.

    Порядок обращений фиксирован: сначала предпосылки (ряд, след, режим), поэтому отказ не
    оставляет наполовину посчитанный отчёт. Сверка следа с рядом обязательна: предупреждения
    печатают числа ряда, и ряд, не покрывающий прогоны, напечатал бы «разрывов нет» там, где
    след стоял в другом месте.
    """
    geometry = row_geometry(rows, interval_length=interval_length)
    _require_traces_within_rows(runs, rows)
    items = (
        stability_warning(stability),
        gaps_warning(geometry),
        forced_exit_warning(runs),
        look_ahead_warning(runs, requested_look_ahead_mode=requested_look_ahead_mode),
    )
    return WarningReport(
        items=items,
        production_use=production_use_verdict(items),
        row_geometry=geometry,
        boundary=PRODUCTION_USE_BOUNDARY,
    )


def production_use_verdict(items: Sequence[WarningItem]) -> str:
    """Вердикт `REQ-backtest-03` из исходов кодов — одно правило на один отчёт.

    Поднятое предупреждение блокирует допуск; при отсутствии поднятых, но с немеренным кодом
    прогон нельзя назвать «без предупреждений», поэтому чистый исход не выдаётся; и только когда
    все четыре кода измерены и чисты, допуск ничем не перекрыт. Открытым остаётся только то, чего
    слой не знает: подтверждения оператора и состояния «предупреждение закрыто» у него нет
    (`PRODUCTION_USE_BOUNDARY`).
    """
    codes = tuple(item.code for item in items)
    if codes != WARNING_CODES:
        raise WarningSetupError(
            f"набор кодов разошёлся с перечнем `§11.4`: {codes}, ожидалось {WARNING_CODES}"
        )
    if any(item.verdict == WARNING_RAISED for item in items):
        return PRODUCTION_USE_BLOCKED
    if any(item.verdict == WARNING_UNMEASURED for item in items):
        return PRODUCTION_USE_UNMEASURED
    return PRODUCTION_USE_CLEAN


def _require_traces_within_rows(runs: Sequence[BacktestRun], rows: Sequence[Candle]) -> None:
    """След обязан лежать внутри ряда: числа разрывов считаются по ряду, а не по памяти о прогоне."""
    if not runs:
        return
    moments = {row.ts for row in rows}
    interval_label = rows[0].interval
    labels: list[str] = []
    for run in runs:
        if len(run.phase_trace) != run.bars * len(EVENT_PHASES):
            raise WarningSetupError(
                f"прогон {run.uid}: строк следа {len(run.phase_trace)} при"
                f" {run.bars * len(EVENT_PHASES)} ожидавшихся (по {len(EVENT_PHASES)} фазы на бар):"
                " усечённый след прячет строки фаз, а вместе с ними и предупреждения"
            )
        if run.interval != interval_label:
            raise WarningSetupError(
                f"прогон {run.uid} интервала {run.interval!r} не равен интервалу ряда"
                f" {interval_label!r}: предупреждения считались бы по другому ряду"
            )
        outside = sorted({record.bar_ts for record in run.phase_trace} - moments)
        if outside:
            raise WarningSetupError(
                f"прогон {run.uid}: баров следа вне ряда {len(outside)}, первый — {outside[0]}"
            )
        labels.append(run.uid)
    if len(set(labels)) != len(labels):
        raise WarningSetupError(
            "одинаковые `uid` у прогонов: предупреждение посчитал бы один след дважды"
        )


__all__ = [
    "PRODUCTION_USE_BLOCKED",
    "PRODUCTION_USE_BOUNDARY",
    "PRODUCTION_USE_CLEAN",
    "PRODUCTION_USE_UNMEASURED",
    "PRODUCTION_USE_VERDICTS",
    "WARNING_CLEAR",
    "WARNING_CODES",
    "WARNING_DISCLAIMER",
    "WARNING_FORCED_EXITS",
    "WARNING_FRAGILE",
    "WARNING_GAPS_IN_DATA",
    "WARNING_LOOKAHEAD_DISABLED",
    "WARNING_MEASURED_UNITS",
    "WARNING_RAISED",
    "WARNING_REASON_MODE_NOT_REPORTED",
    "WARNING_REASON_NO_TRACES",
    "WARNING_REASON_POINT_NOT_REPORTED",
    "WARNING_REASON_SESSION_CARRIER_ABSENT",
    "WARNING_TZ_BASES",
    "WARNING_UNMEASURABLE_CODES",
    "WARNING_UNMEASURED",
    "WARNING_UNMEASURED_REASONS",
    "WARNING_VERDICTS",
    "RowGeometry",
    "WarningItem",
    "WarningReport",
    "WarningSetupError",
    "evaluate_warnings",
    "forced_exit_warning",
    "gaps_warning",
    "look_ahead_warning",
    "production_use_verdict",
    "row_geometry",
    "stability_warning",
]
