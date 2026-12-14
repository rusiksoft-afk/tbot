"""Допуск инструмента к стратегии: whitelist администратора четырьмя измеримыми признаками
(`packages/instrument_catalog/admission.py`).

Срез `R1` задачи `T-203` (`ADR-100` п. 6). Основание приёмки — `docs/tz/01 §1.4`
(`REQ-instrument-catalog-01`) и `REQ-risk-gate-01`: стратегия создаётся только для инструмента
из списка разрешённых — «тикер/класс-код, тип инструмента, секция торгов, доступность торгов» —
«с известными лотностью, шагом цены и валютой». Признак тикера отказывает кодом правила 8 из
`docs/tz/06 §6.1` — `INSTRUMENT_NOT_ALLOWED`, — потому что находка «инструмента нет в списке
разрешённых» и есть правило 8; три остальных слова уточняют то же правило на уровне поля, и кодов
для них ТЗ не выделял. Признаки смежных правил `R10`/`R11` («актуальный статус торгов», «вне
торговой сессии/в клиринг») в списке разрешённых не признаки: отказ называет правило и модуль,
который их измеряет.

Что измеряется:

- **порядок шагов** (`ADMISSION_STEP_ORDER`): при нескольких дефектах карточки называется тот,
  который идёт раньше, — «удалённый инструмент» важнее «не хватает данных», «данных нет» важнее
  «данные устарели», «данные устарели» важнее «пустого списка разрешений». Порядок держится
  пробами на сочетания дефектов, а не подписью;
- **своё слово на каждый измеримый признак** (`WHITELIST_DIMENSION_REFUSALS`): «не тот тикер»,
  «не тот тип инструмента», «не та секция торгов», «торги недоступны» — четыре разные находки,
  и свести их к одной нельзя;
- **два независимых счёта совпавших признаков** (перебор списка администратора и перебор
  закрытого домена): сверяется **состав**, поэтому перестановка и дублирование разрешений в
  списке не меняют вердикт — это отдельные пробы;
- **тотальность по поведению**: одиннадцать исходов (`CATALOG_ADMITTED` и десять отказов)
  выставляются вызовами `admit_instrument`, а не только объявлены в реестре;
- **каркас результата** (`AdmissionResult`): у каждого вердикта непустым обязан быть ровно то
  поле, которое назначено реестром `ADMISSION_VERDICT_PAYLOAD`, и ни одно чужое поле не
  заполнено — проверка идёт по всем одиннадцати вердиктам в обе стороны.

Чего здесь сознательно нет: носителя списка разрешений (кто и когда меняет whitelist — `T-110`),
снятия допуска и отзыва разрешения, измеримых признаков «торговых статусов» и «календаря
торгов» (значения приносит следующий срез с носителями `instrument_trading_status` и
`trading_calendar`), ролей и прав доступа.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from decimal import Decimal
from itertools import combinations
from typing import Any, Final, cast

import pytest

from packages.instrument_catalog import admission as layer
from packages.instrument_catalog.admission import (
    AdmissionCriterion,
    AdmissionResult,
    admit_instrument,
)
from packages.instrument_catalog.card import (
    CARD_ADMISSION_FIELDS,
    CATALOG_CARD_FIELDS_MISSING,
    CATALOG_METADATA_CONFIRMATION_UNMEASURED,
    CATALOG_METADATA_MAX_AGE_HOURS,
    CATALOG_METADATA_STALE_24H,
    InstrumentCard,
)
from packages.instrument_catalog.guards import (
    CATALOG_ARG_DIMENSION_UNKNOWN,
    CATALOG_ARG_FLAG_NOT_BOOL,
    CATALOG_ARG_TEXT_BLANK,
    CATALOG_ARG_VALUES_EMPTY,
    CATALOG_ROW_KEY_MISMATCH,
    CATALOG_ROW_VALUE_UNKNOWN,
    CatalogDataError,
    CatalogSetupError,
)

NOW: Final = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)
#: Тот же потолок, что у карточки: `REQ-instrument-catalog-02` называет его один раз.
STALE_AFTER: Final = timedelta(hours=CATALOG_METADATA_MAX_AGE_HOURS, minutes=1)
CARD_BASE: Final[dict[str, object]] = {
    "uid": "9f0f8ac1-0000-4000-8000-000000000001",
    "ticker": "LKOH",
    "class_code": "EQGD",
    "instrument_type": "акция",
    "exchange": "MOEX",
    "real_exchange": "TQBR",
    "currency": "RUB",
    "lot": 1,
    "min_price_increment": Decimal("0.01"),
    "price": Decimal("7000.5"),
    "tradable": True,
    "status": "NORMAL_TRADING",
    "confirmed_at": NOW - timedelta(minutes=1),
}


def card_of(**changes: object) -> InstrumentCard:
    """Законная допустимая карточка и точечная правка одной клетки."""
    values = dict(CARD_BASE)
    values.update(changes)
    return InstrumentCard(**cast("Any", values))


def crit(dimension: str, *values: object) -> AdmissionCriterion:
    return AdmissionCriterion(dimension=dimension, values=tuple(values))


def criteria_of(**skip: bool) -> tuple[AdmissionCriterion, ...]:
    """Четыре измеримых признака из `§1.4` в порядке перечня; `skip=True` убирает признак."""
    built = (
        crit("тикер/класс-код", "LKOH", "SBER"),
        crit("тип инструмента", "акция"),
        crit("секция торгов", "TQBR", "MOEX"),
        crit("доступность торгов", True),
    )
    return tuple(criterion for criterion in built if not skip.get(criterion.dimension, False))


# --- домен признаков ------------------------------------------------------------------------


def test_признака_четыре_а_признаки_чужих_правил_называют_правило_и_модуль() -> None:
    assert len(layer.WHITELIST_DIMENSIONS) == 4
    assert set(layer.WHITELIST_VALUE_DIMENSIONS) | set(layer.WHITELIST_FLAG_DIMENSIONS) == set(
        layer.WHITELIST_DIMENSIONS
    )
    assert not set(layer.WHITELIST_VALUE_DIMENSIONS) & set(layer.WHITELIST_FLAG_DIMENSIONS)
    assert set(layer.WHITELIST_DIMENSION_REFUSALS) == set(layer.WHITELIST_DIMENSIONS)
    assert len(set(layer.WHITELIST_DIMENSION_REFUSALS.values())) == 4
    assert layer.WHITELIST_DIMENSION_REFUSALS["тикер/класс-код"] == layer.INSTRUMENT_NOT_ALLOWED
    # признаки чужих правил не становятся признаками допуска: перечни не пересекаются, а слово
    # обязано называть и правило `§6.1`, и модуль, которое его измеряет
    neighbours = layer.ADMISSION_NEIGHBOUR_RULE_DIMENSIONS
    assert set(neighbours) == {"торговые статусы", "календарь торгов"}
    assert not set(neighbours) & set(layer.WHITELIST_DIMENSIONS)
    for dimension, triple in neighbours.items():
        assert len(triple) == 3, dimension
        word, rule, module = triple
        assert word.startswith("CATALOG_DIMENSION_DECIDED_BY_"), dimension
        assert rule.split()[0].startswith("R"), dimension
        assert module.startswith("packages/instrument_catalog/"), dimension


def test_поля_признаков_берутся_из_группы_допуска_карточки_и_не_изобретаются() -> None:
    fields = {field for names in layer.WHITELIST_DIMENSION_FIELDS.values() for field in names}
    assert set(layer.WHITELIST_DIMENSION_FIELDS) == set(layer.WHITELIST_DIMENSIONS)
    assert fields <= set(CARD_ADMISSION_FIELDS)
    # четыре измеримых признака описаны шестью полями; остальные пять полей группы — ключ
    # ответа (`uid`), доступность из `§3.4` (`status`) и расчётная тройка `§6.1` п. 9
    assert set(CARD_ADMISSION_FIELDS) - fields == {
        "uid",
        "status",
        "lot",
        "min_price_increment",
        "currency",
    }


def test_реестры_вердиктов_шагов_и_полей_результата_сходятся() -> None:
    assert set(layer.ADMISSION_VERDICT_PAYLOAD) == set(layer.ADMISSION_REFUSALS) | {
        layer.CATALOG_ADMITTED
    }
    assert len(layer.ADMISSION_REFUSALS) == 10
    assert len(set(layer.ADMISSION_REFUSALS)) == 10
    assert set(layer.ADMISSION_STEP_ORDER) <= set(layer.ADMISSION_REFUSALS)
    assert len(set(layer.ADMISSION_STEP_ORDER)) == 6
    payload_fields = set(layer.ADMISSION_VERDICT_PAYLOAD.values()) - {"none"}
    assert payload_fields == set(layer.ADMISSION_PAYLOAD_FIELDS)
    for verdict, payload in layer.ADMISSION_VERDICT_PAYLOAD.items():
        assert payload == "none" or payload in layer.ADMISSION_PAYLOAD_FIELDS, verdict


# --- порядок шагов --------------------------------------------------------------------------


def test_при_нескольких_дефектах_называется_шаг_который_идёт_раньше() -> None:
    broken = card_of(deleted_at=NOW, lot=None, confirmed_at=NOW - STALE_AFTER)
    assert admit_instrument(broken, criteria=(), now=NOW).verdict == layer.CATALOG_CARD_DELETED

    no_fields = card_of(lot=None, currency=None, confirmed_at=NOW - STALE_AFTER)
    result = admit_instrument(no_fields, criteria=(), now=NOW)
    assert result.verdict == CATALOG_CARD_FIELDS_MISSING
    assert set(result.missing_fields) == {"lot", "currency"}

    stale = card_of(confirmed_at=NOW - STALE_AFTER)
    assert admit_instrument(stale, criteria=(), now=NOW).verdict == (CATALOG_METADATA_STALE_24H)
    unmeasured = card_of(confirmed_at=None)
    assert admit_instrument(unmeasured, criteria=(), now=NOW).verdict == (
        CATALOG_METADATA_CONFIRMATION_UNMEASURED
    )
    assert admit_instrument(card_of(), criteria=(), now=NOW).verdict == (
        layer.CATALOG_WHITELIST_EMPTY
    )


def test_граница_устаревания_в_допуске_та_же_что_у_карточки() -> None:
    limit = timedelta(hours=24)
    on_boundary = card_of(confirmed_at=NOW - limit)
    assert admit_instrument(on_boundary, criteria=criteria_of(), now=NOW).verdict == (
        layer.CATALOG_ADMITTED
    )
    just_past = card_of(confirmed_at=NOW - limit - timedelta(microseconds=1))
    assert admit_instrument(just_past, criteria=criteria_of(), now=NOW).verdict == (
        CATALOG_METADATA_STALE_24H
    )


def test_отсутствующий_признак_назван_и_первым_шагом_не_является() -> None:
    result = admit_instrument(card_of(), criteria=criteria_of(**{"секция торгов": True}), now=NOW)
    assert result.verdict == layer.CATALOG_WHITELIST_DIMENSION_MISSING
    assert result.missing_dimensions == ("секция торгов",)
    assert result.criteria_count == 3
    # удалённая карточка всё ещё называется раньше: порядок шагов не поехал
    deleted = card_of(deleted_at=NOW)
    assert (
        admit_instrument(deleted, criteria=criteria_of(**{"секция торгов": True}), now=NOW).verdict
        == layer.CATALOG_CARD_DELETED
    )


# --- признаки: своё слово на каждый ---------------------------------------------------------


def test_каждый_измеримый_признак_называет_своё_слово_отказа() -> None:
    cases = (
        (
            crit("тикер/класс-код", "SBER"),
            layer.INSTRUMENT_NOT_ALLOWED,
            ("тикер/класс-код",),
        ),
        (
            crit("тип инструмента", "облигация"),
            layer.CATALOG_WRONG_INSTRUMENT_TYPE,
            ("тип инструмента",),
        ),
        (
            crit("секция торгов", "SGEM"),
            layer.CATALOG_WRONG_TRADING_SECTION,
            ("секция торгов",),
        ),
        (
            crit("доступность торгов", False),
            layer.CATALOG_UNTRADABLE,
            ("доступность торгов",),
        ),
    )
    for replacement, verdict, unmatched in cases:
        built = tuple(
            replacement if criterion.dimension == replacement.dimension else criterion
            for criterion in criteria_of()
        )
        result = admit_instrument(card_of(), criteria=built, now=NOW)
        assert result.verdict == verdict
        assert result.unmatched_dimensions == unmatched
        assert result.matched_dimensions == () or set(result.matched_dimensions).isdisjoint(
            unmatched
        )


def test_при_двух_несовпадениях_слово_раннего_признака_и_оба_названы() -> None:
    built = (
        crit("тикер/класс-код", "SBER"),
        crit("тип инструмента", "акция"),
        crit("секция торгов", "SGEM"),
        crit("доступность торгов", True),
    )
    result = admit_instrument(card_of(), criteria=built, now=NOW)
    assert result.verdict == layer.INSTRUMENT_NOT_ALLOWED
    assert result.unmatched_dimensions == ("тикер/класс-код", "секция торгов")


def test_признак_считается_совпавшим_если_совпало_любое_из_полей_признака() -> None:
    # секция торгов — это и `exchange`, и `real_exchange`: разрешение называет одну из них
    only_real = card_of(exchange="TQBR", real_exchange="TQBR")
    built = tuple(
        crit("секция торгов", "TQBR") if c.dimension == "секция торгов" else c
        for c in criteria_of()
    )
    assert admit_instrument(only_real, criteria=built, now=NOW).verdict == layer.CATALOG_ADMITTED
    only_exchange = card_of(exchange="MOEX", real_exchange="TQBR")
    narrow = tuple(
        crit("секция торгов", "MOEX") if c.dimension == "секция торгов" else c
        for c in criteria_of()
    )
    assert admit_instrument(only_exchange, criteria=narrow, now=NOW).verdict == (
        layer.CATALOG_ADMITTED
    )


def test_регистр_и_пробелы_не_смягчаются_но_значения_обрезаны_по_краям() -> None:
    lower = tuple(
        crit("тикер/класс-код", "lkoh") if c.dimension == "тикер/класс-код" else c
        for c in criteria_of()
    )
    assert admit_instrument(card_of(), criteria=lower, now=NOW).verdict == (
        layer.INSTRUMENT_NOT_ALLOWED
    )
    padded = tuple(
        crit("тикер/класс-код", "  LKOH  ") if c.dimension == "тикер/класс-код" else c
        for c in criteria_of()
    )
    assert admit_instrument(card_of(), criteria=padded, now=NOW).verdict == layer.CATALOG_ADMITTED


def test_два_независимых_счёта_совпавших_признаков_не_зависят_от_порядка_и_дублей() -> None:
    straight = criteria_of()
    reversed_ = tuple(reversed(straight))
    doubled = (*straight, crit("тип инструмента", "акция"), crit("секция торгов", "TQBR"))
    first = admit_instrument(card_of(), criteria=straight, now=NOW)
    assert first.verdict == layer.CATALOG_ADMITTED
    assert first.matched_dimensions == layer.WHITELIST_DIMENSIONS
    for criteria in (reversed_, doubled):
        other = admit_instrument(card_of(), criteria=criteria, now=NOW)
        assert other.verdict == layer.CATALOG_ADMITTED
        assert other.matched_dimensions == first.matched_dimensions
        assert other.criteria_count == len(criteria)


def test_одиннадцать_исходов_допуска_выставлены_поведением() -> None:
    cases: tuple[tuple[InstrumentCard, tuple[AdmissionCriterion, ...], str], ...] = (
        (card_of(), criteria_of(), layer.CATALOG_ADMITTED),
        (card_of(deleted_at=NOW), criteria_of(), layer.CATALOG_CARD_DELETED),
        (card_of(lot=None), criteria_of(), CATALOG_CARD_FIELDS_MISSING),
        (card_of(confirmed_at=NOW - STALE_AFTER), criteria_of(), CATALOG_METADATA_STALE_24H),
        (
            card_of(confirmed_at=None),
            criteria_of(),
            CATALOG_METADATA_CONFIRMATION_UNMEASURED,
        ),
        (card_of(), (), layer.CATALOG_WHITELIST_EMPTY),
        (
            card_of(),
            criteria_of(**{"доступность торгов": True}),
            layer.CATALOG_WHITELIST_DIMENSION_MISSING,
        ),
        (
            card_of(),
            (
                crit("тикер/класс-код", "SBER"),
                *criteria_of()[1:],
            ),
            layer.INSTRUMENT_NOT_ALLOWED,
        ),
        (
            card_of(),
            (criteria_of()[0], crit("тип инструмента", "облигация"), *criteria_of()[2:]),
            layer.CATALOG_WRONG_INSTRUMENT_TYPE,
        ),
        (
            card_of(),
            (
                criteria_of()[0],
                criteria_of()[1],
                crit("секция торгов", "SGEM"),
                criteria_of()[3],
            ),
            layer.CATALOG_WRONG_TRADING_SECTION,
        ),
        (
            card_of(),
            (*criteria_of()[:3], crit("доступность торгов", False)),
            layer.CATALOG_UNTRADABLE,
        ),
    )
    seen: set[str] = set()
    for row, criteria, expected in cases:
        result = admit_instrument(row, criteria=criteria, now=NOW)
        assert result.verdict == expected, f"{expected}: слой ответил {result.verdict}"
        assert result.criteria_count == len(criteria)
        seen.add(result.verdict)
    assert seen == set(layer.ADMISSION_VERDICT_PAYLOAD)


# --- аргументы вызова -----------------------------------------------------------------------


def test_неизвестный_признак_и_признак_чужого_правила_называются_разными_словами() -> None:
    with pytest.raises(CatalogSetupError) as caught:
        crit("чужой признак", "x")
    assert CATALOG_ARG_DIMENSION_UNKNOWN in str(caught.value)
    cases = (
        ("торговые статусы", layer.CATALOG_DIMENSION_DECIDED_BY_TRADING_STATUS, "R10"),
        ("календарь торгов", layer.CATALOG_DIMENSION_DECIDED_BY_SCHEDULE, "R11"),
    )
    for dimension, word, rule in cases:
        with pytest.raises(CatalogSetupError) as caught:
            crit(dimension, "x")
        text = str(caught.value)
        assert word in text
        assert dimension in text
        assert rule in text
        assert "packages/instrument_catalog/" in text
        # «признака нет» было бы неправдой: признак существует, но решает его не whitelist
        assert CATALOG_ARG_DIMENSION_UNKNOWN not in text


def test_пустой_набор_значений_и_значения_не_того_рода_это_отказ_вызова() -> None:
    with pytest.raises(CatalogSetupError) as caught:
        crit("тип инструмента")
    assert CATALOG_ARG_VALUES_EMPTY in str(caught.value)
    for value in ("", "   ", None, 7):
        with pytest.raises(CatalogSetupError) as caught:
            crit("тип инструмента", value)
        assert CATALOG_ARG_TEXT_BLANK in str(caught.value), f"{value!r}"
    for value in (1, "true", None):
        with pytest.raises(CatalogSetupError) as caught:
            crit("доступность торгов", value)
        assert CATALOG_ARG_FLAG_NOT_BOOL in str(caught.value), f"{value!r}"
    assert crit("доступность торгов", False).values == (False,)


def test_признак_доступности_мерится_флагом_а_не_строкой() -> None:
    """`§3.4` называет доступность торгов флагом (`tradable = true`): разрешение — набор флагов,
    и `False` в наборе означает «недоступные торги тоже допущены», а не строку «false»."""
    permissive = tuple(
        crit("доступность торгов", True, False) if c.dimension == "доступность торгов" else c
        for c in criteria_of()
    )
    assert admit_instrument(card_of(tradable=False), criteria=permissive, now=NOW).verdict == (
        layer.CATALOG_ADMITTED
    )
    strict = tuple(
        crit("доступность торгов", True) if c.dimension == "доступность торгов" else c
        for c in criteria_of()
    )
    assert admit_instrument(card_of(tradable=False), criteria=strict, now=NOW).verdict == (
        layer.CATALOG_UNTRADABLE
    )


# --- каркас результата ----------------------------------------------------------------------


def _payload_for(verdict: str) -> str:
    return layer.ADMISSION_VERDICT_PAYLOAD[verdict]


def _sample_value(name: str) -> tuple[str, ...]:
    if name == "missing_fields":
        return ("lot",)
    if name == "missing_dimensions":
        return ("секция торгов",)
    return ("тип инструмента",)


def test_у_каждого_вердикта_непустым_обязано_быть_назначенное_реестром_поле() -> None:
    for verdict in layer.ADMISSION_VERDICT_PAYLOAD:
        payload = _payload_for(verdict)
        kwargs = {} if payload == "none" else {payload: _sample_value(payload)}
        AdmissionResult(verdict=verdict, criteria_count=1, **cast("Any", kwargs))
        if payload != "none":
            with pytest.raises(CatalogDataError) as caught:
                AdmissionResult(verdict=verdict, criteria_count=1)
            assert CATALOG_ROW_KEY_MISMATCH in str(caught.value)
            text = str(caught.value)
            assert verdict in text
            assert payload in text


def test_чужое_заполненное_поле_вердикта_отказывается() -> None:
    for verdict in layer.ADMISSION_VERDICT_PAYLOAD:
        payload = _payload_for(verdict)
        base = {} if payload == "none" else {payload: _sample_value(payload)}
        for name in layer.ADMISSION_PAYLOAD_FIELDS:
            if name == payload:
                continue
            kwargs = dict(base)
            kwargs[name] = _sample_value(name)
            with pytest.raises(CatalogDataError) as caught:
                AdmissionResult(verdict=verdict, criteria_count=1, **cast("Any", kwargs))
            text = str(caught.value)
            assert CATALOG_ROW_KEY_MISMATCH in text
            assert name in text, f"{verdict}: отказ не называет чужое поле {name} ({text})"


def test_результат_не_несёт_чужих_признаков_полей_и_отрицательного_счёта() -> None:
    with pytest.raises(CatalogSetupError) as caught:
        AdmissionResult(
            verdict=layer.INSTRUMENT_NOT_ALLOWED,
            criteria_count=1,
            unmatched_dimensions=("чужой признак",),
        )
    assert CATALOG_ARG_DIMENSION_UNKNOWN in str(caught.value)
    with pytest.raises(CatalogSetupError) as caught:
        AdmissionResult(
            verdict=CATALOG_CARD_FIELDS_MISSING,
            criteria_count=1,
            missing_fields=("чужое_поле",),
        )
    assert CATALOG_ROW_VALUE_UNKNOWN in str(caught.value)
    with pytest.raises(CatalogSetupError) as caught:
        AdmissionResult(verdict="ЧУЖОЙ ВЕРДИКТ", criteria_count=1)
    assert CATALOG_ROW_VALUE_UNKNOWN in str(caught.value)
    with pytest.raises(CatalogDataError) as caught_count:
        AdmissionResult(verdict=layer.CATALOG_ADMITTED, criteria_count=-1, matched_dimensions=())
    assert CATALOG_ROW_VALUE_UNKNOWN in str(caught_count.value)


def test_признаки_допуска_считаются_одинаково_на_всём_домене_наборов_и_карточек() -> None:
    """Два счёта совпавших признаков (`ADR-100` п. 5) сверяются перебором: 16 наборов списка
    администратора (включая пустой) x семь карточек, каждый вызов — прямым порядком и
    обратным. На всём этом домене расхождений двух счётов ноль, и именно поэтому ветвь
    «счёта разошлись» остаётся страховкой, а не рабочей ветвью (ряды `B015` и `R052` матрицы
    подмен названы оформлением, а не спрятаны)."""
    straight_all = criteria_of()
    subsets: list[tuple[AdmissionCriterion, ...]] = [
        tuple(chosen)
        for size in range(len(straight_all) + 1)
        for chosen in combinations(straight_all, size)
    ]
    cards: tuple[InstrumentCard, ...] = (
        card_of(),
        card_of(tradable=False),
        card_of(instrument_type="паевой фонд"),
        card_of(real_exchange="CFETS"),
        card_of(ticker="VAZ"),
        card_of(deleted_at=NOW),
        card_of(confirmed_at=NOW - STALE_AFTER),
    )
    whitelist_verdicts = {
        layer.CATALOG_ADMITTED,
        layer.INSTRUMENT_NOT_ALLOWED,
        layer.CATALOG_WRONG_INSTRUMENT_TYPE,
        layer.CATALOG_WRONG_TRADING_SECTION,
        layer.CATALOG_UNTRADABLE,
        layer.CATALOG_WHITELIST_EMPTY,
        layer.CATALOG_WHITELIST_DIMENSION_MISSING,
    }
    checked = 0
    verdicts: set[str] = set()
    for subset in subsets:
        for card in cards:
            straight = admit_instrument(card, criteria=subset, now=NOW)
            flipped = admit_instrument(card, criteria=tuple(reversed(subset)), now=NOW)
            assert straight.verdict == flipped.verdict, (subset, card.ticker)
            assert (
                straight.matched_dimensions == flipped.matched_dimensions
            ), f"{subset}: два счёта разошлись по порядку"
            assert straight.criteria_count == flipped.criteria_count == len(subset)
            verdicts.add(straight.verdict)
            if straight.verdict in whitelist_verdicts:
                joined = set(straight.matched_dimensions) | set(straight.unmatched_dimensions)
                assert joined <= set(layer.WHITELIST_DIMENSIONS)
                assert not (set(straight.matched_dimensions) & set(straight.unmatched_dimensions))
            checked += 1
    assert checked >= 100
    assert len(verdicts) >= 7
