"""Оффлайн-половина геометрии уровней, слайсов, денег и пауз сетки (`TZ` §5.1, `ADR-139`).

Значения — общий эталонный набор `tests/unit/grid_rows.py` (второй набор запрещён, приём
`ADR-101`); охранные ветки носителя проверяются подменой **значений** уже законного разбора
через `raw_params`, а не обходом фильтра разбора (`ADR-139` п. 7).
"""

from __future__ import annotations

from decimal import ROUND_FLOOR, Context, Decimal
from itertools import pairwise
from typing import cast

import pytest

from packages.instrument_catalog.card import InstrumentCard
from packages.strategy_grid import levels as grid_levels
from packages.strategy_grid.levels import (
    GRID_LEVEL_ARG_NOT_CARD,
    GRID_LEVEL_ARG_NOT_PARAMS,
    GRID_LEVEL_AVERAGE_PRICE_REQUIRED,
    GRID_LEVEL_CAP_EXCEEDED,
    GRID_LEVEL_CAPITAL_AS_FLOAT,
    GRID_LEVEL_CAPITAL_NOT_AMOUNT,
    GRID_LEVEL_CAPITAL_NOT_POSITIVE,
    GRID_LEVEL_CARD_FIELD_INVALID,
    GRID_LEVEL_CARD_FIELD_MISSING,
    GRID_LEVEL_COUNT_DIVERGED,
    GRID_LEVEL_FACTOR_NOT_ALLOWED,
    GRID_LEVEL_FACTOR_NOT_AMOUNT,
    GRID_LEVEL_MOVE_BASE_NOT_POSITIVE,
    GRID_LEVEL_MOVE_FACT_REQUIRED,
    GRID_LEVEL_ONE_LOT_UNAFFORDABLE,
    GRID_LEVEL_ORDER_COUNT_EXCEEDED,
    GRID_LEVEL_PRICE_AS_FLOAT,
    GRID_LEVEL_PRICE_NOT_AMOUNT,
    GRID_LEVEL_PRICE_NOT_POSITIVE,
    GRID_LEVEL_RSI_NOT_AMOUNT,
    GRID_LEVEL_RSI_NOT_SUPPLIED,
    GRID_LEVEL_RSI_OUT_OF_DOMAIN,
    GRID_LEVEL_SIDE_UNKNOWN,
    GRID_LEVEL_STEP_BELOW_TICK,
    GRID_LEVEL_TAKE_PROFIT_MODE_UNKNOWN,
    GRID_LEVEL_TARGET_PRICE_NOT_POSITIVE,
    GRID_LEVELS_COLLAPSED,
    GRID_NORMALIZATION_DIRECTIONS,
    GRID_REASON_CAPITAL_BELOW_ONE_LOT,
    GRID_RSI_FACT_CEILING,
    GRID_RSI_FACT_FLOOR,
    GRID_SLICE_NO_SPLIT,
    GRID_STEP_BASE_INDEX,
    GRID_TAKE_PROFIT_MODES,
    GridTable,
    build_grid_table,
    entry_paused_by_move,
    entry_paused_by_rsi,
    split_level_slices,
    take_profit_price,
)
from packages.strategy_grid.params import (
    GRID_PARAM_SPECS,
    GridParams,
    GridParamsDataError,
    GridParamsSetupError,
)
from tests.unit.grid_rows import grid_params, make_card, object_set, raw_params

ANCHOR = Decimal("100")
CAPITAL = Decimal("10000")


def _baseline(**param_overrides: object) -> tuple[GridParams, InstrumentCard]:
    params = grid_params(base_step_pct=Decimal("0.5"), **param_overrides)
    return params, make_card()


def _table(**param_overrides: object) -> GridTable:
    params, card = _baseline(**param_overrides)
    return build_grid_table(params, card=card, anchor_price=ANCHOR, capital_allocated=CAPITAL)


# --- геометрия --------------------------------------------------------------------------------


def test_геометрия_считается_от_предыдущего_уровня_и_вторым_счётом() -> None:
    """Шаг — процент от цены **предыдущего** уровня; независимый пересчёт совпадает."""
    table = _table()
    assert [str(level.price) for level in table.levels] == ["99.50", "99.00", "98.50", "98.01"]
    context = Context(prec=28)
    expected = ANCHOR
    prices: list[Decimal] = []
    for _ in range(4):
        raw = context.multiply(expected, context.subtract(Decimal(1), Decimal("0.005")))
        expected = raw
        prices.append(raw.quantize(Decimal("0.01"), rounding=ROUND_FLOOR))
    assert [level.price for level in table.levels] == prices


def test_шаг_первого_уровня_не_ниже_шага_цены() -> None:
    """0.2 % от 100 = 0.2 при шаге 1: уровень нельзя выразить ценой — отдельное слово."""
    params = grid_params(base_step_pct=Decimal("0.2"))
    with pytest.raises(GridParamsDataError) as caught:
        build_grid_table(
            params,
            card=make_card(tick=Decimal("1")),
            anchor_price=ANCHOR,
            capital_allocated=CAPITAL,
        )
    assert str(caught.value).startswith(GRID_LEVEL_STEP_BELOW_TICK)


def test_шаг_первого_уровня_ровно_шаг_цены_законен() -> None:
    """1 % от 100 = 1.00 при шаге 1.00: ровно на границе уровня не ниже шага — сетка строится.

    Ослабление `Lt→LtE` в охране шага красит эту пробу на границе, оставляя зелёной
    прежнюю пробу «ниже шага — отдельное слово».
    """
    params = grid_params(base_step_pct=Decimal("1"))
    table = build_grid_table(
        params,
        card=make_card(tick=Decimal("1")),
        anchor_price=ANCHOR,
        capital_allocated=CAPITAL,
    )
    assert len(table.levels) == 4
    assert [str(level.price) for level in table.levels] == ["99", "98", "97", "96"]


def test_бюджета_уровня_ровно_на_один_лот_хватает() -> None:
    """Бюджет уровня (`инвариант 2` / 4) ровно равен цене одного лота — отказывать не за что.

    Ослабление `Gt→GtE` в охране «лот не влезает в бюджет уровня» красит ровно здесь:
    цена 99.00 при бюджете 99.00 законна, а «не влезает» начинается строго выше.
    """
    params = grid_params(base_step_pct=Decimal("1"))
    table = build_grid_table(
        params,
        card=make_card(),
        anchor_price=ANCHOR,
        capital_allocated=Decimal("396"),
        capital_safety_factor=Decimal("1"),
    )
    assert len(table.levels) == 4
    assert table.money_total <= Decimal("396")


def test_схлопнутые_уровни_названы_словом() -> None:
    """Два уровня после нормализации совпадают: «сетка из 6 уровней» врала бы числу заявок."""
    params = grid_params(base_step_pct=Decimal("0.2"), levels=6)
    with pytest.raises(GridParamsDataError) as caught:
        build_grid_table(
            params,
            card=make_card(tick=Decimal("1")),
            anchor_price=Decimal("500.995"),
            capital_allocated=Decimal("100000"),
        )
    assert str(caught.value).startswith(GRID_LEVELS_COLLAPSED)


def test_сторона_определяет_направление_цен_и_нормализации() -> None:
    """`short` — уровни вверх; перечня направлений нормализации закрыт и равен двум."""
    table = _table(direction="short")
    prices = [level.price for level in table.levels]
    assert all(b > a for a, b in pairwise(prices))
    assert table.levels[0].price == Decimal("100.50")
    assert table.levels[1].price == Decimal("101.01")
    assert set(GRID_NORMALIZATION_DIRECTIONS) == {"down", "up"}
    assert len(GRID_NORMALIZATION_DIRECTIONS) == 2


def test_нумерация_уровней_начинается_с_единицы_без_пропусков() -> None:
    """Номер уровня печатается прогону; GRID_STEP_BASE_INDEX — одно число старта."""
    table = _table(levels=6)
    assert GRID_STEP_BASE_INDEX == 1
    assert [level.level_no for level in table.levels] == [1, 2, 3, 4, 5, 6]


def test_лоты_уровня_округляются_вниз_по_множителю() -> None:
    """1.3^i при минимуме 1 лот: 1,1.3,1.69,2.197 → 1,1,1,2 лота (вниз, не «ближе»)."""
    table = _table(volume_mult=Decimal("1.3"))
    assert [level.lots for level in table.levels] == [1, 1, 1, 2]


# --- порезка уровня на слайсы ------------------------------------------------------------------


def test_слайсы_держат_потолок_одной_заявки_и_сумму_уровня() -> None:
    """9 лотов при потолке 4: (4,4,1) — сумма равна лотам уровня, а не «примерно»."""
    table = _table(order_lots_min=9, slice_max_lots=4, volume_mult=Decimal("1.0"))
    assert all(level.lots == 9 for level in table.levels)
    assert all(level.slices == (4, 4, 1) for level in table.levels)
    assert table.order_count == 3 * 4


def test_ноль_потолка_означает_не_резать() -> None:
    """`slice_max_lots = 0` — один слайс на уровень; слово-значение заперто."""
    assert GRID_SLICE_NO_SPLIT == 0
    assert split_level_slices(9, GRID_SLICE_NO_SPLIT) == (9,)


def test_пустое_число_лотов_не_плодит_слайсов() -> None:
    """Пустой уровень — пустой набор слайсов, а не (0,) и не отказ.

    Отрицательных лотов публичный вход не передаёт (единственный вызов в носителе —
    счётчик уровней `≥ 0`); снятие защиты `lots ≤ 0` на достижимом домене неотличимо —
    посылку запирает гейт числом вызовов `split_level_slices` в носителе.
    """
    assert split_level_slices(0, 4) == ()
    assert split_level_slices(4, 4) == (4,)
    assert split_level_slices(5, 4) == (4, 1)


# --- деньги и число заявок ---------------------------------------------------------------------


def test_капитала_не_хватает_на_один_лот_и_причина_названа() -> None:
    """50 на уровень 99.5 — не «пустая сетка», а слово и отметка причины."""
    params, card = _baseline()
    with pytest.raises(GridParamsDataError) as caught:
        build_grid_table(params, card=card, anchor_price=ANCHOR, capital_allocated=Decimal("50"))
    text = str(caught.value)
    assert text.startswith(GRID_LEVEL_ONE_LOT_UNAFFORDABLE)
    assert GRID_REASON_CAPITAL_BELOW_ONE_LOT in text


def test_бюджет_уровней_превышен_инвариантом_2() -> None:
    """Сумма уровней ≤ 0.9×капитала: 486.13 при потолке 405 — отказ, не усечение."""
    params, card = _baseline(volume_mult=Decimal("1.3"))
    with pytest.raises(GridParamsDataError) as caught:
        build_grid_table(params, card=card, anchor_price=ANCHOR, capital_allocated=Decimal("450"))
    assert str(caught.value).startswith(GRID_LEVEL_CAP_EXCEEDED)


def test_заявок_больше_чем_разрешает_минута() -> None:
    """`max_orders_per_min = 2` при четырёх уровнях — отказ, а не часть_levels_молча."""
    params, card = _baseline(max_orders_per_min=2)
    with pytest.raises(GridParamsDataError) as caught:
        build_grid_table(params, card=card, anchor_price=ANCHOR, capital_allocated=CAPITAL)
    assert str(caught.value).startswith(GRID_LEVEL_ORDER_COUNT_EXCEEDED)


def test_вторые_счёта_денег_числа_заявок_и_уровней_совпадают() -> None:
    """Инварианты 1 и 3: сумма `money`, сумма слайсов и число против параметра `levels`."""
    table = _table(volume_mult=Decimal("1.3"))
    params, _ = _baseline(volume_mult=Decimal("1.3"))
    assert table.money_total == sum(level.money for level in table.levels)
    assert table.order_count == sum(len(level.slices) for level in table.levels)
    assert table.level_count == len(table.levels) == params.count("levels")
    assert table.cap == (CAPITAL * Decimal("0.9")).quantize(Decimal("0.01"))


# --- род аргументов и охрана карточки ----------------------------------------------------------


def test_карточка_и_набор_не_того_рода_отказаны_до_арифметики() -> None:
    """`InstrumentCard`/`GridParams` угадываются не по наличию полей — имена слов заперты."""
    params, card = _baseline()
    with pytest.raises(GridParamsSetupError) as caught:
        build_grid_table(
            params,
            card=cast("InstrumentCard", "card"),
            anchor_price=ANCHOR,
            capital_allocated=CAPITAL,
        )
    assert str(caught.value).startswith(GRID_LEVEL_ARG_NOT_CARD)
    with pytest.raises(GridParamsSetupError) as caught:
        build_grid_table(
            cast("GridParams", {}), card=card, anchor_price=ANCHOR, capital_allocated=CAPITAL
        )
    assert str(caught.value).startswith(GRID_LEVEL_ARG_NOT_PARAMS)


def test_лот_или_шаг_цены_отсутствуют_названы() -> None:
    """Карточка без `lot`/`min_price_increment`: геометрия не выводится догадкой."""
    params = grid_params(base_step_pct=Decimal("0.5"))
    for absent in (
        object_set(make_card(), "lot", None),
        object_set(make_card(), "min_price_increment", None),
    ):
        with pytest.raises(GridParamsDataError) as caught:
            build_grid_table(params, card=absent, anchor_price=ANCHOR, capital_allocated=CAPITAL)
        assert str(caught.value).startswith(GRID_LEVEL_CARD_FIELD_MISSING)


def test_поле_карточки_не_положительное_или_текст_отвергается() -> None:
    """Лот 0, лот текстом, шаг 0 и отрицательный шаг — слово дефекта поля, не «нет поля»."""
    params = grid_params(base_step_pct=Decimal("0.5"))
    for broken in (
        object_set(make_card(), "lot", 0),
        object_set(make_card(), "lot", "1"),
        object_set(make_card(), "min_price_increment", Decimal("0")),
        object_set(make_card(), "min_price_increment", Decimal("-0.01")),
        object_set(make_card(), "min_price_increment", "0.5"),
    ):
        with pytest.raises(GridParamsDataError) as caught:
            build_grid_table(params, card=broken, anchor_price=ANCHOR, capital_allocated=CAPITAL)
        assert str(caught.value).startswith(GRID_LEVEL_CARD_FIELD_INVALID)


def test_цена_якоря_и_капитал_по_родам_своими_словами() -> None:
    """Шесть слов «род аргумента»: текст, `float`, не-положительное — у каждого своё."""
    params, card = _baseline()
    cases = [
        ({"anchor_price": "100", "capital_allocated": CAPITAL}, GRID_LEVEL_PRICE_NOT_AMOUNT),
        ({"anchor_price": 100.0, "capital_allocated": CAPITAL}, GRID_LEVEL_PRICE_AS_FLOAT),
        (
            {"anchor_price": Decimal("0"), "capital_allocated": CAPITAL},
            GRID_LEVEL_PRICE_NOT_POSITIVE,
        ),
        ({"anchor_price": ANCHOR, "capital_allocated": "1000"}, GRID_LEVEL_CAPITAL_NOT_AMOUNT),
        ({"anchor_price": ANCHOR, "capital_allocated": 1000.0}, GRID_LEVEL_CAPITAL_AS_FLOAT),
        (
            {"anchor_price": ANCHOR, "capital_allocated": Decimal("0")},
            GRID_LEVEL_CAPITAL_NOT_POSITIVE,
        ),
    ]
    for kwargs, word in cases:
        with pytest.raises(GridParamsDataError) as caught:
            # вызов намеренно нетипизированный: слова про род аргумента
            build_grid_table(params, card=card, **cast("dict[str, Decimal]", kwargs))
        assert str(caught.value).startswith(word)


def test_коэффициент_безопасности_рода_и_коридора() -> None:
    """Только `Decimal` и только (0,1]: текст, 0 и 1.5 — два разных слова."""
    params, card = _baseline()
    with pytest.raises(GridParamsDataError) as caught:
        build_grid_table(
            params,
            card=card,
            anchor_price=ANCHOR,
            capital_allocated=CAPITAL,
            capital_safety_factor="0.9",
        )
    assert str(caught.value).startswith(GRID_LEVEL_FACTOR_NOT_AMOUNT)
    for bad in (Decimal("0"), Decimal("1.5")):
        with pytest.raises(GridParamsDataError) as caught:
            build_grid_table(
                params,
                card=card,
                anchor_price=ANCHOR,
                capital_allocated=CAPITAL,
                capital_safety_factor=bad,
            )
        assert str(caught.value).startswith(GRID_LEVEL_FACTOR_NOT_ALLOWED)
    table = build_grid_table(
        params,
        card=card,
        anchor_price=ANCHOR,
        capital_allocated=CAPITAL,
        capital_safety_factor=Decimal("1"),
    )
    assert table.cap == (CAPITAL * Decimal("1")).quantize(Decimal("0.01"))


# --- паузы входа -------------------------------------------------------------------------------


def test_пауза_по_rsi_полосой_и_факт_своими_словами() -> None:
    """Вне [25;75] — пауза; ровно на границе — нет; факт отсутствует/вне домена — слова."""
    params, _ = _baseline()
    assert entry_paused_by_rsi(params, rsi=Decimal("24")) is True
    assert entry_paused_by_rsi(params, rsi=Decimal("25")) is False
    assert entry_paused_by_rsi(params, rsi=Decimal("75")) is False
    assert entry_paused_by_rsi(params, rsi=Decimal("76")) is True
    with pytest.raises(GridParamsDataError) as caught:
        entry_paused_by_rsi(params, rsi=None)
    assert str(caught.value).startswith(GRID_LEVEL_RSI_NOT_SUPPLIED)
    with pytest.raises(GridParamsDataError) as caught:
        entry_paused_by_rsi(params, rsi=Decimal("101"))
    assert str(caught.value).startswith(GRID_LEVEL_RSI_OUT_OF_DOMAIN)
    for bad in (24.0, "24"):
        with pytest.raises(GridParamsDataError) as caught:
            entry_paused_by_rsi(params, rsi=bad)
        assert str(caught.value).startswith(GRID_LEVEL_RSI_NOT_AMOUNT)


def test_домен_факта_rsi_выведен_из_строк_реестра_одним_числом() -> None:
    """Границы факта RSI — те же клетки §5.1, что у границ значений: второго перечня нет."""
    assert GRID_RSI_FACT_FLOOR == GRID_PARAM_SPECS["pause_rsi_low"].floor == 0
    assert GRID_RSI_FACT_CEILING == GRID_PARAM_SPECS["pause_rsi_high"].ceiling == 100


def test_пауза_по_движению_строго_больше_порога() -> None:
    """Ровно на пороге 3 % паузы нет; обвал тоже считается; ряда нет — отдельное слово."""
    params, _ = _baseline()
    assert (
        entry_paused_by_move(params, price_now=Decimal("103"), price_5m_ago=Decimal("100")) is False
    )
    assert (
        entry_paused_by_move(params, price_now=Decimal("103.01"), price_5m_ago=Decimal("100"))
        is True
    )
    assert (
        entry_paused_by_move(params, price_now=Decimal("96"), price_5m_ago=Decimal("100")) is True
    )
    with pytest.raises(GridParamsDataError) as caught:
        entry_paused_by_move(params, price_now=Decimal("103"))
    assert str(caught.value).startswith(GRID_LEVEL_MOVE_FACT_REQUIRED)
    with pytest.raises(GridParamsDataError) as caught:
        entry_paused_by_move(params, price_now=Decimal("103"), price_5m_ago=Decimal("0"))
    assert str(caught.value).startswith(GRID_LEVEL_MOVE_BASE_NOT_POSITIVE)


# --- тейк-профит -------------------------------------------------------------------------------


def test_тейк_от_средней_цены_без_средней_отказан() -> None:
    """`avg_plus` без средней цены: цена входа вместо средней — домысел, а не подмена."""
    params, _ = _baseline()
    with pytest.raises(GridParamsDataError) as caught:
        take_profit_price(params, entry_price=Decimal("100"))
    assert str(caught.value).startswith(GRID_LEVEL_AVERAGE_PRICE_REQUIRED)
    assert take_profit_price(
        params, entry_price=Decimal("100"), average_price=Decimal("98")
    ) == Decimal("99.1760")
    with pytest.raises(GridParamsDataError) as caught:
        take_profit_price(params, entry_price=Decimal("100"), average_price=98.0)
    assert str(caught.value).startswith(GRID_LEVEL_PRICE_AS_FLOAT)


def test_тейк_от_цены_входа_зеркален_стороне() -> None:
    """`target_price` — цель от входа уровня; у `short` цель ниже входа."""
    long_params = raw_params(take_profit_mode="target_price")
    assert take_profit_price(long_params, entry_price=Decimal("100")) == Decimal("101.2")
    short_params = raw_params(take_profit_mode="target_price", direction="short")
    assert take_profit_price(short_params, entry_price=Decimal("100")) == Decimal("98.8")


def test_тейк_чужой_режим_и_чужая_цена_названы() -> None:
    """Режим вне домена и нулевая/текстовая цена — три отдельных слова."""
    with pytest.raises(GridParamsDataError) as caught:
        take_profit_price(raw_params(take_profit_mode="trail"), entry_price=Decimal("100"))
    assert str(caught.value).startswith(GRID_LEVEL_TAKE_PROFIT_MODE_UNKNOWN)
    with pytest.raises(GridParamsDataError) as caught:
        take_profit_price(raw_params(take_profit_mode="target_price"), entry_price=Decimal("0"))
    assert str(caught.value).startswith(GRID_LEVEL_TARGET_PRICE_NOT_POSITIVE)
    with pytest.raises(GridParamsDataError) as caught:
        take_profit_price(raw_params(take_profit_mode="target_price"), entry_price="100")
    assert str(caught.value).startswith(GRID_LEVEL_PRICE_NOT_AMOUNT)
    assert set(GRID_TAKE_PROFIT_MODES) == {"avg_plus", "target_price"}
    assert len(GRID_TAKE_PROFIT_MODES) == 2


# --- охранные ветки носителя --------------------------------------------------------------------


def test_сторона_вне_домена_и_пустое_число_уровней_названы_носителем() -> None:
    """Значение, которое разбор не пропустит, обязано отказывать и в слое таблицы."""
    flat = raw_params(direction="flat")
    with pytest.raises(GridParamsDataError) as caught:
        build_grid_table(flat, card=make_card(), anchor_price=ANCHOR, capital_allocated=CAPITAL)
    assert str(caught.value).startswith(GRID_LEVEL_SIDE_UNKNOWN)
    empty = raw_params(levels=0)
    with pytest.raises(GridParamsDataError) as caught:
        build_grid_table(empty, card=make_card(), anchor_price=ANCHOR, capital_allocated=CAPITAL)
    assert str(caught.value).startswith(GRID_LEVEL_COUNT_DIVERGED)


def test_арифметика_прямых_аргументов_отсекает_float_и_не_конечные_числа() -> None:
    """`float` в аргументах расчёта, `NaN` и `Infinity` — слова рода, а не арифметика `NaN`.

    Ветка «не конечное число» в `build_grid_table` — единственная, кто называет
    `GRID_LEVEL_PRICE_NOT_AMOUNT`/`GRID_LEVEL_CAPITAL_NOT_AMOUNT` для конечного типа
    `Decimal` с неконечным значением: снятие этой ветви красит пробу (`ADR-139` п. 4).
    """
    params, card = _baseline()
    with pytest.raises(GridParamsDataError) as caught:
        build_grid_table(params, card=card, anchor_price=100.0, capital_allocated=CAPITAL)
    assert str(caught.value).startswith(GRID_LEVEL_PRICE_AS_FLOAT)
    with pytest.raises(GridParamsDataError) as caught:
        build_grid_table(params, card=card, anchor_price=ANCHOR, capital_allocated=float(CAPITAL))
    assert str(caught.value).startswith(GRID_LEVEL_CAPITAL_AS_FLOAT)
    with pytest.raises(GridParamsDataError) as caught:
        build_grid_table(
            params,
            card=card,
            anchor_price=ANCHOR,
            capital_allocated=CAPITAL,
            capital_safety_factor=0.9,
        )
    assert str(caught.value).startswith(GRID_LEVEL_FACTOR_NOT_AMOUNT)
    with pytest.raises(GridParamsDataError) as caught:
        build_grid_table(params, card=card, anchor_price=Decimal("NaN"), capital_allocated=CAPITAL)
    assert str(caught.value).startswith(GRID_LEVEL_PRICE_NOT_AMOUNT)
    with pytest.raises(GridParamsDataError) as caught:
        build_grid_table(
            params, card=card, anchor_price=ANCHOR, capital_allocated=Decimal("Infinity")
        )
    assert str(caught.value).startswith(GRID_LEVEL_CAPITAL_NOT_AMOUNT)


def test_направление_нормализации_берётся_из_закрытого_домена() -> None:
    """Нормализация вниз и вверх зеркальны, чужое направление — слово домена.

    Охрана `GRID_NORMALIZATION_DIRECTIONS` в носителе одна: снятие её ветви оставляет
    неизвестное направление без отказа, и эта проба краснеет (`ADR-139` п. 7).
    """
    normalize = grid_levels.__dict__["_normalize"]
    assert normalize(Decimal("100.017"), Decimal("0.01"), direction="down") == Decimal("100.01")
    assert normalize(Decimal("100.017"), Decimal("0.01"), direction="up") == Decimal("100.02")
    with pytest.raises(GridParamsDataError) as caught:
        normalize(Decimal("100.017"), Decimal("0.01"), direction="sideways")
    assert str(caught.value).startswith(GRID_LEVEL_SIDE_UNKNOWN)


# --- закрытия находок матрицы подмен (`ADR-139` п. 7) -----------------------------------------


def test_мелкие_цена_и_капитал_не_называются_нулевыми() -> None:
    """Цена 0.50 и капитал 1 законны: охрана нуля не расширена до «не дороже 1».

    Положительная точка «больше нуля, но меньше единицы» держит знак `Gt`, а не
    `GtE`: расширение охраны краснит пробу, потому что законный мелкий ряд ушёл бы
    в слово `…_NOT_POSITIVE` (`ADR-139` п. 7).
    """
    params, card = _baseline()
    with pytest.raises(GridParamsDataError) as caught:
        build_grid_table(
            params,
            card=card,
            anchor_price=Decimal("0.5"),
            capital_allocated=Decimal("1"),
        )
    assert not any(
        str(caught.value).startswith(word)
        for word in (GRID_LEVEL_PRICE_NOT_POSITIVE, GRID_LEVEL_CAPITAL_NOT_POSITIVE)
    )


def test_сетка_из_одного_уровня_строится() -> None:
    """`levels = 1` допустимо доменом: расстояние шага меряется до **первого** уровня.

    Перестановка `prices[0]`/`prices[1]` в охране первого уровня на сетке из одного
    уровня даёт выход за границу списка, а не молчание (`ADR-139` п. 7).
    """
    table = _table(levels=1)
    assert len(table.levels) == 1
    assert str(table.levels[0].price) == "99.50"


def test_капитал_ровно_на_потолке_инварианта_2_принят() -> None:
    """`money_total` ровно на потолке `0.9 × капитала` законен: сравнение строгое."""
    params = grid_params(base_step_pct=Decimal("1"), levels=1)
    table = build_grid_table(
        params,
        card=make_card(tick=Decimal("1")),
        anchor_price=ANCHOR,
        capital_allocated=Decimal("110"),
    )
    assert table.cap == Decimal("99.0")
    assert table.money_total == Decimal("99")


def test_заявки_ровно_на_пределе_минуты_приняты() -> None:
    """`order_count == max_orders_per_min` законен: инвариант 7 сравнивает строго."""
    table = _table(levels=6, max_orders_per_min=6)
    assert table.order_count == 6
    assert table.level_count == 6


def test_пауза_по_движению_и_цель_дешёвого_ряда_законны() -> None:
    """0.55 против ряда 0.50 — это 10 % больше порога 3 %; база процента жива на мелких рядах.

    Запасная база краснит пробу: при нулевом ряду слой отказывает словом, а при
    «базе = текущая цена» пауза исчезла бы молча (`ADR-139` п. 7).
    """
    params = grid_params()
    assert (
        entry_paused_by_move(params, price_now=Decimal("0.55"), price_5m_ago=Decimal("0.5")) is True
    )
    assert take_profit_price(
        params, entry_price=Decimal("0.5"), average_price=Decimal("0.5")
    ) > Decimal(0)


def test_срезке_передано_целое_число_лотов_носителем_значения() -> None:
    """`split_level_slices` принимает целые лоты: дробный лот типом не выразить.

    Поэтому «доля целого лота» в срезке недостижима и не обязана называться словом;
    посылка заперта аннотациями носителя и суммой слайсов (`ADR-139` п. 7).
    """
    annotations = split_level_slices.__annotations__
    assert annotations["lots"] is int or annotations["lots"] == "int"
    assert split_level_slices(6, 2) == (2, 2, 2)
