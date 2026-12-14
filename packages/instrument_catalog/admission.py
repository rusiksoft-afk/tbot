"""Допуск инструмента к стратегии: whitelist администратора и измеримость его признаков
(`REQ-risk-gate-01`, `docs/tz/01 §1.4`, `ADR-100`, `T-203` `R1`).

`docs/tz/01 §1.4` называет whitelist администратора четырьмя признаками — «тикер/класс-код,
тип инструмента, секция торгов, доступность торгов» — и этот перечень разобран закрытым
списком `WHITELIST_DIMENSIONS`: все четыре мерятся полями карточки, и второго перечня признаков
в слое нет. Тот же пункт требует «с известными лотностью, шагом цены и валютой; инструмент без
этих данных — отказ» — за это отвечает `card.py` (правило `R09` из `docs/tz/06 §6.1`).

Смежные правила того же перечня проверок (`docs/tz/06 §6.1`) whitelist **не** решает, и в
списке администратора их нет: «актуальный статус торгов» — это правило `R10`
(`TRADING_STATUS_FORBIDDEN`, его измеряет `trading_status.py`), «вне торговой сессии/в клиринг»
— правило `R11` (`OUTSIDE_SESSION`, его измеряет `schedule.py`). Если вызов всё-таки подставляет
такой признак в список разрешений, отказ называет не «признак неизвестен», а правило и модуль,
который его решает: `ADMISSION_NEIGHBOUR_RULE_DIMENSIONS` с тройкой слов на каждое. Молчание
выглядело бы как «признак не подошёл», а выдуманный признак допуска — как требование ТЗ, которого
в нём нет.

Порядок решений заперт словами (`ADR-092` приём «порядок решений заперт словами»): снятая
карточка -> не хватает расчётных данных -> возраст подтверждения -> неполный whitelist ->
несовпадение измеримого признака (правило `R08`). Каждый шаг называет своё слово, и отказ одного
шага нельзя выдать за отказ другого.

Строгая половина, названная основанием: whitelist обязан называть **все** четыре измеримых
признака. Признак, которого в списке администратора нет, пришлось бы читать как «не
ограничен», и тогда любой инструмент проходил бы по этому признаку; консервативное чтение
держит отказ `CATALOG_WHITELIST_DIMENSION_MISSING` (тот же класс решения, что `ADR-055` п. 4
про связывающий порог). Ослабить чтение можно только правкой ТЗ или записанным ответом
заказчика.

Чего здесь нет: ролевой охраны (`ADR-017`, `REQ-identity-01` — решает слой охраны, не слой
допуска), порога ликвидности и спреда (правило `R13` `SPREAD_TOO_WIDE` и `max_spread_bps` из
`docs/tz/06 §6.5`: у слоя нет носителя ликвидности — `docs/tz/04 §4.3` держит `liquidation`
классом рынка по `docs/tz/03 §3.5`, а не меру доступности стакана; это названо позицией
`ADR-100` п. 8 и относится к `T-110`), итоговых правил `R10`/`R11` (их значения измеряют
`trading_status.py` и `schedule.py`, а решение о заявке принимает риск-гейт), журнала
`§8.7`, решений уведомлений (`ADR-028`), базы, сети, метрологии и времени «сейчас».
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from types import MappingProxyType
from typing import Final

from packages.instrument_catalog.card import (
    CARD_FIELD_GROUPS,
    CATALOG_CARD_FIELDS_MISSING,
    CATALOG_FIELD_GROUP_ADMISSION,
    CATALOG_METADATA_CONFIRMATION_UNMEASURED,
    CATALOG_METADATA_STALE_24H,
    InstrumentCard,
    card_metadata_gap,
    metadata_freshness,
)
from packages.instrument_catalog.guards import (
    CATALOG_ARG_DIMENSION_UNKNOWN,
    CATALOG_ARG_VALUES_EMPTY,
    CATALOG_ROW_KEY_MISMATCH,
    CATALOG_ROW_VALUE_UNKNOWN,
    CatalogDataError,
    CatalogSetupError,
    require_argument_flag,
    require_argument_text,
)

# --- признаки whitelist ---------------------------------------------------------------------

#: Признаки допуска — ровно четыре токена `docs/tz/01 §1.4`, порядок — порядок пункта ТЗ.
#: Состав сверяется с текстом ТЗ контрактом (`ADR-100` п. 6): «добавить признак» и «забыть
#: названный» красят CI одинаково, и второго перечня признаков в слое нет.
WHITELIST_DIMENSIONS: Final[tuple[str, ...]] = (
    "тикер/класс-код",
    "тип инструмента",
    "секция торгов",
    "доступность торгов",
)

#: Признак -> поля карточки, которыми он мерится. `секция торгов` мерится двумя колонками
#: `§4.3` (`exchange` и `real_exchange`), потому что `§3.2` называет и площадку, и торговый
#: код, а карточка обязана отвечать обеими.
WHITELIST_DIMENSION_FIELDS: Final[MappingProxyType[str, tuple[str, ...]]] = MappingProxyType(
    {
        "тикер/класс-код": ("ticker", "class_code"),
        "тип инструмента": ("instrument_type",),
        "секция торгов": ("exchange", "real_exchange"),
        "доступность торгов": ("tradable",),
    }
)

#: Признак, который мерится значением поля, а не флагом доступности.
WHITELIST_VALUE_DIMENSIONS: Final[tuple[str, ...]] = (
    "тикер/класс-код",
    "тип инструмента",
    "секция торгов",
)

#: Признак, который мерится флагом `tradable` (`docs/tz/03 §3.4`: «торговля доступна
#: (`tradable = true`)»).
WHITELIST_FLAG_DIMENSIONS: Final[tuple[str, ...]] = ("доступность торгов",)

CATALOG_DIMENSION_DECIDED_BY_TRADING_STATUS: Final = "CATALOG_DIMENSION_DECIDED_BY_TRADING_STATUS"
CATALOG_DIMENSION_DECIDED_BY_SCHEDULE: Final = "CATALOG_DIMENSION_DECIDED_BY_SCHEDULE"

#: Признаки, которые whitelist решать не должен: их измеряют другие модули пакета по другим
#: правилам `docs/tz/06 §6.1` — «актуальный статус торгов» это `R10` (`TRADING_STATUS_FORBIDDEN`,
#: `trading_status.py`), «вне торговой сессии/в клиринг» — `R11` (`OUTSIDE_SESSION`,
#: `schedule.py`). В `§1.4` этих признаков нет, поэтому отказ обязан назвать правило и модуль,
#: а не притворяться признаком допуска и не сводиться к `CATALOG_ARG_DIMENSION_UNKNOWN`.
ADMISSION_NEIGHBOUR_RULE_DIMENSIONS: Final[MappingProxyType[str, tuple[str, ...]]] = (
    MappingProxyType(
        {
            "торговые статусы": (
                CATALOG_DIMENSION_DECIDED_BY_TRADING_STATUS,
                "R10 TRADING_STATUS_FORBIDDEN",
                "packages/instrument_catalog/trading_status.py",
            ),
            "календарь торгов": (
                CATALOG_DIMENSION_DECIDED_BY_SCHEDULE,
                "R11 OUTSIDE_SESSION",
                "packages/instrument_catalog/schedule.py",
            ),
        }
    )
)

# --- вердикты и слова отказа ----------------------------------------------------------------

CATALOG_ADMITTED: Final = "CATALOG_ADMITTED"
#: Код правила 8 `docs/tz/06 §6.1` — берётся текстом ТЗ, а не придумывается слоем: находка
#: «инструмента нет в списке разрешённых» обязана совпадать с кодом, который увидит UI и
#: `strategy_events` (`docs/tz/06 §6.4`: коды `R01`…`R35` — публичный протокол).
INSTRUMENT_NOT_ALLOWED: Final = "INSTRUMENT_NOT_ALLOWED"
CATALOG_WHITELIST_EMPTY: Final = "CATALOG_WHITELIST_EMPTY"
CATALOG_WHITELIST_DIMENSION_MISSING: Final = "CATALOG_WHITELIST_DIMENSION_MISSING"
CATALOG_CARD_DELETED: Final = "CATALOG_CARD_DELETED"
CATALOG_WRONG_INSTRUMENT_TYPE: Final = "CATALOG_WRONG_INSTRUMENT_TYPE"
CATALOG_WRONG_TRADING_SECTION: Final = "CATALOG_WRONG_TRADING_SECTION"
CATALOG_UNTRADABLE: Final = "CATALOG_UNTRADABLE"

#: Слово отказа на каждый измеримый признак: «не тот тикер» и «недоступны торги» — разные
#: находки, и сводить их к одному слову нельзя. Для тикера словом служит сам код правила 8
#: (`INSTRUMENT_NOT_ALLOWED`); три остальных — уточнения того же правила на уровне поля, кода
#: которым ТЗ не выделял, и это названо, а не выдано за коды `R01`…`R35`.
WHITELIST_DIMENSION_REFUSALS: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "тикер/класс-код": INSTRUMENT_NOT_ALLOWED,
        "тип инструмента": CATALOG_WRONG_INSTRUMENT_TYPE,
        "секция торгов": CATALOG_WRONG_TRADING_SECTION,
        "доступность торгов": CATALOG_UNTRADABLE,
    }
)

#: Порядок шагов проверки. Четыре признака перебираются в порядке `§1.4`, и первым называется
#: отказ того признака, который идёт раньше: опечатка в списке администратора видна как конкретная
#: находка, а не как «что-то не совпало».
ADMISSION_STEP_ORDER: Final[tuple[str, ...]] = (
    CATALOG_CARD_DELETED,
    CATALOG_CARD_FIELDS_MISSING,
    CATALOG_METADATA_STALE_24H,
    CATALOG_METADATA_CONFIRMATION_UNMEASURED,
    CATALOG_WHITELIST_EMPTY,
    CATALOG_WHITELIST_DIMENSION_MISSING,
)

ADMISSION_REFUSALS: Final[tuple[str, ...]] = (
    CATALOG_CARD_DELETED,
    CATALOG_CARD_FIELDS_MISSING,
    CATALOG_METADATA_STALE_24H,
    CATALOG_METADATA_CONFIRMATION_UNMEASURED,
    CATALOG_WHITELIST_EMPTY,
    CATALOG_WHITELIST_DIMENSION_MISSING,
    INSTRUMENT_NOT_ALLOWED,
    CATALOG_WRONG_INSTRUMENT_TYPE,
    CATALOG_WRONG_TRADING_SECTION,
    CATALOG_UNTRADABLE,
)

#: Какое поле результата обязано быть непустым при каждом вердикте. Закрытое отображение, и
#: каждое слово выставлено хотя бы одной ветвью `admit_instrument`.
#: Поля результата, которые могут нести находку: ровно одно на вердикт.
ADMISSION_PAYLOAD_FIELDS: Final[tuple[str, ...]] = (
    "matched_dimensions",
    "unmatched_dimensions",
    "missing_dimensions",
    "missing_fields",
)

ADMISSION_VERDICT_PAYLOAD: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        CATALOG_ADMITTED: "matched_dimensions",
        CATALOG_CARD_DELETED: "none",
        CATALOG_CARD_FIELDS_MISSING: "missing_fields",
        CATALOG_METADATA_STALE_24H: "none",
        CATALOG_METADATA_CONFIRMATION_UNMEASURED: "none",
        CATALOG_WHITELIST_EMPTY: "none",
        CATALOG_WHITELIST_DIMENSION_MISSING: "missing_dimensions",
        INSTRUMENT_NOT_ALLOWED: "unmatched_dimensions",
        CATALOG_WRONG_INSTRUMENT_TYPE: "unmatched_dimensions",
        CATALOG_WRONG_TRADING_SECTION: "unmatched_dimensions",
        CATALOG_UNTRADABLE: "unmatched_dimensions",
    }
)


@dataclass(frozen=True)
class AdmissionCriterion:
    """Одно разрешение администратора: признак и набор значений, которые допускаются.

    Значения проверяются при создании: пустой набор не мог бы совпасть ни с одним
    инструментом, а значит это отказ вызова, а не «инструмент не допущен». Для признака
    доступности значения — флаги, для остальных — непустые строки; сравнение ведётся точным
    совпадением, регистра не меняется (второй грамматики сравнения слой не заводит).
    """

    dimension: str
    values: tuple[object, ...]

    def __post_init__(self) -> None:
        if self.dimension not in WHITELIST_DIMENSIONS:
            if self.dimension in ADMISSION_NEIGHBOUR_RULE_DIMENSIONS:
                word, rule, module = ADMISSION_NEIGHBOUR_RULE_DIMENSIONS[self.dimension]
                raise CatalogSetupError(
                    f"признак whitelist: {word} ({self.dimension}) — признак решает правило "
                    f"{rule}, его измеряет {module}, а не список разрешённых инструментов"
                )
            raise CatalogSetupError(
                f"признак whitelist: {CATALOG_ARG_DIMENSION_UNKNOWN} ({self.dimension})"
            )
        if not self.values:
            raise CatalogSetupError(
                f"признак whitelist {self.dimension}: {CATALOG_ARG_VALUES_EMPTY}"
            )
        if self.dimension in WHITELIST_FLAG_DIMENSIONS:
            object.__setattr__(
                self,
                "values",
                tuple(
                    require_argument_flag(value, where=f"whitelist {self.dimension}")
                    for value in self.values
                ),
            )
        else:
            object.__setattr__(
                self,
                "values",
                tuple(
                    require_argument_text(value, where=f"whitelist {self.dimension}")
                    for value in self.values
                ),
            )


@dataclass(frozen=True)
class AdmissionResult:
    """Вердикт допуска и названные признаки/поля, из-за которых инструмент не допущен."""

    verdict: str
    criteria_count: int
    matched_dimensions: tuple[str, ...] = ()
    unmatched_dimensions: tuple[str, ...] = ()
    missing_dimensions: tuple[str, ...] = ()
    missing_fields: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.verdict not in ADMISSION_VERDICT_PAYLOAD:
            raise CatalogSetupError(
                f"AdmissionResult: {CATALOG_ROW_VALUE_UNKNOWN} ({self.verdict})"
            )
        if self.criteria_count < 0:
            raise CatalogDataError(
                f"AdmissionResult: {CATALOG_ROW_VALUE_UNKNOWN} (число признаков)"
            )
        for name in ("matched_dimensions", "unmatched_dimensions", "missing_dimensions"):
            for dimension in getattr(self, name):
                if dimension not in WHITELIST_DIMENSIONS:
                    raise CatalogSetupError(
                        f"AdmissionResult: {CATALOG_ARG_DIMENSION_UNKNOWN} ({dimension})"
                    )
        for field in self.missing_fields:
            if field not in _ADMISSION_FIELD_SET:
                raise CatalogSetupError(f"AdmissionResult: {CATALOG_ROW_VALUE_UNKNOWN} ({field})")
        payload = ADMISSION_VERDICT_PAYLOAD[self.verdict]
        for name in ADMISSION_PAYLOAD_FIELDS:
            filled = bool(getattr(self, name))
            if name == payload:
                if not filled:
                    raise CatalogDataError(
                        f"AdmissionResult: {CATALOG_ROW_KEY_MISMATCH} "
                        f"(вердикт {self.verdict} без поля {name})"
                    )
            elif filled:
                raise CatalogDataError(
                    f"AdmissionResult: {CATALOG_ROW_KEY_MISMATCH} "
                    f"(вердикт {self.verdict} и чужое поле {name})"
                )


def admit_instrument(
    card: InstrumentCard, *, criteria: tuple[AdmissionCriterion, ...], now: datetime
) -> AdmissionResult:
    """Допущен ли инструмент (`REQ-risk-gate-01`) и каким словом назван отказ.

    `now` приходит параметром: слой не знает «сейчас» (приём `ADR-056` п. 3), а возраст
    подтверждения входит в проверку, потому что `docs/tz/01 §1.4` требует допуска «с известными
    лотностью, шагом цены и валютой», а `REQ-instrument-catalog-02` снимает силу метаданных
    старше 24 ч.
    """
    if card.deleted_at is not None:
        return AdmissionResult(verdict=CATALOG_CARD_DELETED, criteria_count=len(criteria))

    gap = card_metadata_gap(card, group=CATALOG_FIELD_GROUP_ADMISSION)
    if gap.verdict == CATALOG_CARD_FIELDS_MISSING:
        return AdmissionResult(
            verdict=CATALOG_CARD_FIELDS_MISSING,
            criteria_count=len(criteria),
            missing_fields=gap.missing_fields,
        )

    freshness = metadata_freshness(card, now=now)
    if freshness.verdict == CATALOG_METADATA_STALE_24H:
        return AdmissionResult(verdict=CATALOG_METADATA_STALE_24H, criteria_count=len(criteria))
    if freshness.verdict == CATALOG_METADATA_CONFIRMATION_UNMEASURED:
        return AdmissionResult(
            verdict=CATALOG_METADATA_CONFIRMATION_UNMEASURED, criteria_count=len(criteria)
        )

    if not criteria:
        return AdmissionResult(verdict=CATALOG_WHITELIST_EMPTY, criteria_count=0)

    named = {criterion.dimension for criterion in criteria}
    missing = tuple(dim for dim in WHITELIST_DIMENSIONS if dim not in named)
    if missing:
        return AdmissionResult(
            verdict=CATALOG_WHITELIST_DIMENSION_MISSING,
            criteria_count=len(criteria),
            missing_dimensions=missing,
        )

    matched_by_criteria = _dimensions_matched_by_criteria(card, criteria)
    matched, unmatched = _dimensions_of_domain(card, criteria)
    if set(matched_by_criteria) != set(matched) or len(matched_by_criteria) != len(matched):
        raise CatalogDataError(
            f"допуск: {CATALOG_ROW_VALUE_UNKNOWN} (два счёта совпавших признаков разошлись)"
        )
    if unmatched:
        refusal = WHITELIST_DIMENSION_REFUSALS[unmatched[0]]
        return AdmissionResult(
            verdict=refusal,
            criteria_count=len(criteria),
            unmatched_dimensions=unmatched,
        )
    return AdmissionResult(
        verdict=CATALOG_ADMITTED,
        criteria_count=len(criteria),
        matched_dimensions=matched,
    )


#: Поля группы допуска — то же множество, которое читает `card_metadata_gap`: поле берётся из
#: закрытого реестра карточки, а не переписывается здесь вторым перечнем.
_ADMISSION_FIELD_SET: Final[frozenset[str]] = frozenset(
    CARD_FIELD_GROUPS[CATALOG_FIELD_GROUP_ADMISSION]
)


def _dimension_matches(card: InstrumentCard, dimension: str, criterion: AdmissionCriterion) -> bool:
    """Совпадение признака: значения списка администратора против полей карточки."""
    if criterion.dimension != dimension:
        return False
    for field in WHITELIST_DIMENSION_FIELDS[dimension]:
        if card.field_value(field) in criterion.values:
            return True
    return False


def _dimensions_matched_by_criteria(
    card: InstrumentCard, criteria: tuple[AdmissionCriterion, ...]
) -> tuple[str, ...]:
    """Первый счёт: перебираем список администратора и собираем признаки, которые сработали.

    Порядок здесь — порядок списка администратора, а не порядок домена: сверяется **состав**
    совпавших признаков (в `admit_instrument`), а не их последовательность, иначе перестановка
    разрешений в списке читалась бы как расхождение двух счётов.
    """
    matched: list[str] = []
    for criterion in criteria:
        if criterion.dimension in matched:
            continue
        if _dimension_matches(card, criterion.dimension, criterion):
            matched.append(criterion.dimension)
    return tuple(matched)


def _dimensions_of_domain(
    card: InstrumentCard, criteria: tuple[AdmissionCriterion, ...]
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Второй независимый счёт: перебираем закрытый домен признаков и отвечаем на каждый."""
    matched: list[str] = []
    unmatched: list[str] = []
    for dimension in WHITELIST_DIMENSIONS:
        if any(_dimension_matches(card, dimension, criterion) for criterion in criteria):
            matched.append(dimension)
        else:
            unmatched.append(dimension)
    return tuple(matched), tuple(unmatched)


__all__ = [
    "ADMISSION_NEIGHBOUR_RULE_DIMENSIONS",
    "ADMISSION_PAYLOAD_FIELDS",
    "ADMISSION_REFUSALS",
    "ADMISSION_STEP_ORDER",
    "ADMISSION_VERDICT_PAYLOAD",
    "CATALOG_ADMITTED",
    "CATALOG_CARD_DELETED",
    "CATALOG_DIMENSION_DECIDED_BY_SCHEDULE",
    "CATALOG_DIMENSION_DECIDED_BY_TRADING_STATUS",
    "CATALOG_UNTRADABLE",
    "CATALOG_WHITELIST_DIMENSION_MISSING",
    "CATALOG_WHITELIST_EMPTY",
    "CATALOG_WRONG_INSTRUMENT_TYPE",
    "CATALOG_WRONG_TRADING_SECTION",
    "INSTRUMENT_NOT_ALLOWED",
    "WHITELIST_DIMENSIONS",
    "WHITELIST_DIMENSION_FIELDS",
    "WHITELIST_DIMENSION_REFUSALS",
    "WHITELIST_FLAG_DIMENSIONS",
    "WHITELIST_VALUE_DIMENSIONS",
    "AdmissionCriterion",
    "AdmissionResult",
    "admit_instrument",
]
