"""Общий эталонный набор значений для оффлайн-половины `T-404` `R1`.

Один набор на два файла проверок: второй набор значений запрещён (приёмы `ADR-101`,
`ADR-088`). Числа здесь — написания из таблицы `TZ` §5.1 и из реестра слоя; гейт
`tests/contract/test_strategy_grid_contract.py` сверяет реестр с текстом ТЗ, а эти значения
служат поведенческим прогонам, поэтому второго списка параметров ни здесь, ни в файлах проб
нет: `full_declared` строится из `GRID_PARAM_SPECS`.
"""

from __future__ import annotations

from decimal import Decimal
from types import MappingProxyType

from packages.common.config import Contour
from packages.instrument_catalog.card import InstrumentCard
from packages.strategy_grid.params import (
    GRID_PARAM_SPECS,
    SOURCE_DERIVED_DEFAULT,
    SOURCE_TZ_DEFAULT,
    GridParams,
    parse_grid_params,
)

CARD_UID = "RU0000A16UG6-GAZPROF"
CARD_TICK_DEFAULT = Decimal("0.01")


def make_card(
    *,
    lot: int = 1,
    tick: Decimal = CARD_TICK_DEFAULT,
) -> InstrumentCard:
    """Карточка с расчётными полями, которые читаёт `build_grid_table`.

    Только шесть обязательных полей заполнены намеренно: слою сетки нужны `lot` и
    `min_price_increment` (и ничего больше), и пробы обязаны это показывать.
    """

    return InstrumentCard(
        uid=CARD_UID,
        ticker="GAZPROF",
        class_code="TQBR",
        instrument_type="stock_share",
        exchange="TQBR",
        real_exchange="MOEX",
        lot=lot,
        min_price_increment=tick,
        is_in_default_portfolio=True,
    )


def full_declared(*, omit: tuple[str, ...] = (), **overrides: object) -> dict[str, object]:
    """Полное объявление параметров: каждое значение — из строки реестра `§5.1`.

    `omit` снимает имена (тогда дефолт берётся слоем: заводской или производный),
    `overrides` правит отдельные значения пробы. `recenter_trigger_pct` по умолчанию снят —
    иначе производная ветвь никогда бы не исполнялась.
    """

    declared: dict[str, object] = {}
    for name, spec in GRID_PARAM_SPECS.items():
        if name in omit or name == "recenter_trigger_pct":
            continue
        if spec.default_source == SOURCE_TZ_DEFAULT and spec.default is not None:
            declared[name] = spec.default
        elif spec.kind == "domain":
            declared[name] = spec.domain[0]
        elif spec.kind == "flag":
            declared[name] = False
        elif spec.floor is not None:
            declared[name] = spec.floor
    declared.update(overrides)
    return declared


def grid_params(**overrides: object) -> GridParams:
    """Разобранная конфигурация на эталонных значениях (контур `sandbox`, тариф 5 б.п.)."""

    declared = full_declared()
    declared.update(overrides)
    return parse_grid_params(
        declared,
        contour=Contour.SANDBOX,
        commission_bps=Decimal("5"),
    )


def derived_free_params(**declared_overrides: object) -> GridParams:
    """Конфигурация без `recenter_trigger_pct`: источник значения — производный дефолт."""

    declared = full_declared()
    declared.update(declared_overrides)
    assert "recenter_trigger_pct" not in declared
    return parse_grid_params(declared, contour=Contour.SANDBOX, commission_bps=Decimal("5"))


def object_set(card: InstrumentCard, name: str, value: object) -> InstrumentCard:
    """Карточка с подменённым полем — для охранных веток `build_grid_table`.

    Карточка рядового источника уже прошла проверку при создании (`ADR-100`), поэтому
    «отсутствующее»/«нулевое»/«отрицательное» поле подаёт только прямая запись в
    замороженный ряд: слой обязан назвать дефект поля сам, а не полагаться на валидность.
    """
    object.__setattr__(card, name, value)
    return card


def raw_params(**replaced: object) -> GridParams:
    """Разобранный эталон с подменёнными **значениями** — для охранных веток носителя.

    Носитель значения подаёт слою строки базы: слой обязан отказать на значении, которое
    разбор никогда не пропустит. Проходной фильтр разбора при этом не обходится —
    подменяется только тело уже законного набора (`ADR-139` п. 7).
    """
    base = grid_params()
    values = dict(base.values)
    sources = dict(base.sources)
    for name, value in replaced.items():
        values[name] = value
        sources[name] = "declared"
    return GridParams(
        values=MappingProxyType(values),
        sources=MappingProxyType(sources),
        contour="sandbox",
        ceremony_required=False,
        undeclared_facts=(),
    )


__all__ = [
    "CARD_TICK_DEFAULT",
    "CARD_UID",
    "SOURCE_DERIVED_DEFAULT",
    "derived_free_params",
    "full_declared",
    "grid_params",
    "make_card",
    "object_set",
    "raw_params",
]
