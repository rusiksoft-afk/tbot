"""Оффлайн-половина реестра параметров и разбора конфигурации сетки (`TZ` §5.1, `ADR-139`).

Каждая проверка называет границу из таблицы раздела 6 оформления `ADR-139`; второй набор
значений не заводился — общий эталонный набор лежит в `tests/unit/grid_rows.py` (приём
`ADR-101`).
"""

from __future__ import annotations

from decimal import Decimal
from typing import cast

import pytest

from packages.common.config import Contour
from packages.strategy_grid.params import (
    GRID_ARG_CONTOUR_UNKNOWN,
    GRID_ARG_DECLARED_NOT_MAPPING,
    GRID_DOMAIN_VALUE_UNKNOWN,
    GRID_FACT_ROW_UNDECLARED,
    GRID_HARD_CAP_EXCEEDED,
    GRID_PARAM_ABOVE_CEILING,
    GRID_PARAM_BELOW_FLOOR,
    GRID_PARAM_REFUSALS,
    GRID_PARAM_SPECS,
    GRID_PARAM_UNKNOWN,
    GRID_PARAM_VALUE_REQUIRED,
    GRID_RISK_CODE_PAIRS,
    GRID_RISK_LIMIT_PAIRS,
    GRID_RSI_ORDER_REVERSED,
    GRID_STOP_MODE_OFF_NOT_PAPER,
    GRID_TZ65_NAME_ALIASES,
    GRID_TZ_CELL_NAMES,
    GRID_TZ_ROW_NAMES,
    GRID_UNROWED_NAMES,
    GRID_VALUE_AS_FLOAT,
    GRID_VALUE_NOT_AMOUNT,
    GRID_VALUE_NOT_COUNT,
    GRID_VALUE_NOT_FLAG,
    GRID_VALUE_NOT_TEXT,
    GRID_VALUE_SOURCES,
    SOURCE_DECLARED,
    SOURCE_DERIVED_DEFAULT,
    SOURCE_OPERATOR_CONFIG,
    SOURCE_TZ_DEFAULT,
    GridParamsDataError,
    GridParamsSetupError,
    parse_grid_params,
)
from tests.unit.grid_rows import derived_free_params, full_declared, grid_params

# --- реестр и строки таблицы ---------------------------------------------------------------


def test_реестр_называет_каждый_параметр_строкой_таблицы() -> None:
    """Границы 25/24/5: имя каждой строки — параметр реестра, имена клеток — тоже."""
    assert len(GRID_PARAM_SPECS) == 25
    assert set(GRID_TZ_ROW_NAMES) == set(GRID_PARAM_SPECS)
    assert len(GRID_TZ_CELL_NAMES) == 24
    cells = set(GRID_TZ_CELL_NAMES) - {"pause_rsi_low/high"}
    cells |= {"pause_rsi_low", "pause_rsi_high"}
    assert cells <= set(GRID_PARAM_SPECS)
    assert set(GRID_UNROWED_NAMES) == {
        "max_slippage_bps",
        "capital_allocated",
        "capital_safety_factor",
        "cancel_before_clearing",
        "one_cycle_only",
    }


def test_роды_значений_выведены_числом_и_пары_кодов_из_соседей() -> None:
    """Роды: 6 домена, 12 целых, 7 точных, 2 флага — второй перечень родов не заводился."""
    kinds = [spec.kind for spec in GRID_PARAM_SPECS.values()]
    assert kinds.count("domain") == 6
    assert kinds.count("count") == 10
    assert kinds.count("amount") == 7
    assert kinds.count("flag") == 2
    assert dict(GRID_RISK_CODE_PAIRS)["max_slippage_bps"] == "R24"
    assert GRID_TZ65_NAME_ALIASES[0][0] == "min_price_age_ms"
    assert GRID_TZ65_NAME_ALIASES[0][1] == "max_price_age_ms"
    assert ("levels", "grid.levels_max", "6", "1", "6") in GRID_RISK_LIMIT_PAIRS


def test_перечень_отказов_реестра_заперт_значениями() -> None:
    """Закрытый состав: имена перечня существуют, слова различимы, пустых половин нет."""
    assert len(GRID_PARAM_REFUSALS) == 13
    assert GRID_PARAM_UNKNOWN in GRID_PARAM_REFUSALS
    assert GRID_PARAM_ABOVE_CEILING in GRID_PARAM_REFUSALS
    assert len(set(GRID_PARAM_REFUSALS)) == len(GRID_PARAM_REFUSALS)
    assert all(name.isupper() for name in GRID_PARAM_REFUSALS)


# --- разбор: законные формы ------------------------------------------------------------------


def test_полное_объявление_принимается_с_источником_объявлено() -> None:
    """Значение из конфига пользователя помечается `declared`, а не `tz_default`."""
    declared = full_declared(levels=3)
    assert "recenter_trigger_pct" not in declared  # в эталоне он снят
    params = parse_grid_params(declared, contour=Contour.SANDBOX, commission_bps=Decimal("5"))
    assert params.count("levels") == 3
    assert params.sources["levels"] == SOURCE_DECLARED
    assert set(GRID_VALUE_SOURCES) == {
        SOURCE_DECLARED,
        SOURCE_TZ_DEFAULT,
        SOURCE_OPERATOR_CONFIG,
        SOURCE_DERIVED_DEFAULT,
    }


def test_пропущенное_имя_получает_заводское_значение_строки() -> None:
    """Полы/потолки читаются из реестра: пропуск имени — `tz_default`, а не пустота."""
    declared = full_declared(omit=("levels", "max_drawdown_pct"))
    assert "levels" not in declared
    assert "max_drawdown_pct" not in declared
    params = parse_grid_params(declared, contour=Contour.SANDBOX, commission_bps=Decimal("5"))
    assert params.count("levels") == 4
    assert params.sources["levels"] == SOURCE_TZ_DEFAULT
    assert params.amount("max_drawdown_pct") == Decimal("4.0")


def test_значения_неизменяемы_после_разбора() -> None:
    """Конфигурация прогона не должна меняться посреди шага (`MappingProxyType`)."""
    params = grid_params()
    values = cast("dict[str, object]", params.values)
    with pytest.raises(TypeError):
        values["levels"] = 9


# --- разбор: границы клетки «Диапазон» --------------------------------------------------------


def test_пол_снимается_словом_ниже_пола() -> None:
    """`levels = 0` и `base_step_pct` ниже 0.2 — граница клетки «Диапазон» (§5.1)."""
    for name, bad in (("levels", 0), ("base_step_pct", Decimal("0.1"))):
        with pytest.raises(GridParamsDataError) as caught:
            parse_grid_params({name: bad}, contour=Contour.SANDBOX, commission_bps=Decimal("5"))
        assert str(caught.value).startswith(GRID_PARAM_BELOW_FLOOR)


def test_жёсткий_системный_потолок_называется_своим_словом() -> None:
    """`levels = 7` и `volume_mult = 1.35` — потолок метода, не пользовательская граница."""
    for name, bad in (("levels", 7), ("volume_mult", Decimal("1.35"))):
        with pytest.raises(GridParamsDataError) as caught:
            parse_grid_params({name: bad}, contour=Contour.SANDBOX, commission_bps=Decimal("5"))
        assert str(caught.value).startswith(GRID_HARD_CAP_EXCEEDED)


def test_границы_диапазона_клетки_законны() -> None:
    """Ровно на полу и ровно на потолке клетки «Диапазон» — значение принято без вердиктов.

    Границы держат сравнения `GRID_PARAM_BELOW_FLOOR`/`GRID_PARAM_ABOVE_CEILING`: ослабление
    знака на границе (`LtE→Lt`, `GtE→Gt`) красит эту пробу, а законные значения внутри
    клетки остаются зелёными обеими ногами. `base_step_pct = 5` — граница производного
    `recenter_trigger_pct` (2×5 = 10 ровно на потолке строки): ослабление `Gt→GtE` в
    производной охране красит ровно здесь.
    """
    for name, edge in (
        ("levels", 1),
        ("levels", 6),
        ("base_step_pct", Decimal("0.2")),
        ("base_step_pct", Decimal("5")),
    ):
        params = parse_grid_params(
            {name: edge}, contour=Contour.SANDBOX, commission_bps=Decimal("5")
        )
        assert params.values[name] == edge


def test_обращение_не_по_контракту_названо_словом_настройки() -> None:
    """`declared` не отображением и контур не из закрытого домена — слова ошибки обращения.

    Оба отказа стоят до всякой сверки значений; снятие любой из двух ветвей красит пробу,
    потому что этих слов больше не выставляет ни одна другая ветвь (`ADR-139` раздел 4).
    """
    with pytest.raises(GridParamsSetupError) as caught:
        parse_grid_params(
            cast("dict[str, object]", "5"), contour=Contour.SANDBOX, commission_bps=Decimal("5")
        )
    assert str(caught.value).startswith(GRID_ARG_DECLARED_NOT_MAPPING)
    with pytest.raises(GridParamsSetupError) as caught:
        parse_grid_params({}, contour=cast(Contour, "sandbox"), commission_bps=Decimal("5"))
    assert str(caught.value).startswith(GRID_ARG_CONTOUR_UNKNOWN)


def test_множитель_на_обеих_границах_законен() -> None:
    """Конец «1.0…1.3`» — значения на границах принимаются без вердикта."""
    for good in (Decimal("1.0"), Decimal("1.3")):
        assert grid_params(volume_mult=good).amount("volume_mult") == good


# --- разбор: род значения ---------------------------------------------------------------------


def test_число_рода_целое_не_принимает_вещественное() -> None:
    """`levels = 2.0` — `float` (§2.7), а `levels = "4"` — текст: два разных слова."""
    with pytest.raises(GridParamsDataError) as caught:
        parse_grid_params({"levels": 2.0}, contour=Contour.SANDBOX, commission_bps=Decimal("5"))
    assert str(caught.value).startswith(GRID_VALUE_AS_FLOAT)
    with pytest.raises(GridParamsDataError) as caught:
        parse_grid_params({"levels": "4"}, contour=Contour.SANDBOX, commission_bps=Decimal("5"))
    assert str(caught.value).startswith(GRID_VALUE_NOT_COUNT)


def test_цена_рода_точная_не_принимает_вещественное_и_текст() -> None:
    """Род `amount`: `0.5` двоицей и `"0.5"` строкой отвергаются разными словами."""
    with pytest.raises(GridParamsDataError) as caught:
        parse_grid_params(
            {"base_step_pct": 0.5}, contour=Contour.SANDBOX, commission_bps=Decimal("5")
        )
    assert str(caught.value).startswith(GRID_VALUE_AS_FLOAT)
    with pytest.raises(GridParamsDataError) as caught:
        parse_grid_params(
            {"base_step_pct": "0.5"}, contour=Contour.SANDBOX, commission_bps=Decimal("5")
        )
    assert str(caught.value).startswith(GRID_VALUE_NOT_AMOUNT)


def test_логическое_значение_текстом_отвергается() -> None:
    """`allow_margin = "true"` — строка вместо флага: отдельное слово, не «неизвестное значение»."""
    with pytest.raises(GridParamsDataError) as caught:
        parse_grid_params(
            {"allow_margin": "true"}, contour=Contour.SANDBOX, commission_bps=Decimal("5")
        )
    assert str(caught.value).startswith(GRID_VALUE_NOT_FLAG)


def test_домен_вне_перечня_значений_отвергается() -> None:
    """`direction = "flat"` — вне домена `long/short`: значение, а не род."""
    with pytest.raises(GridParamsDataError) as caught:
        parse_grid_params(
            {"direction": "flat"}, contour=Contour.SANDBOX, commission_bps=Decimal("5")
        )
    assert str(caught.value).startswith(GRID_DOMAIN_VALUE_UNKNOWN)


def test_домен_числом_отвергается_словом_рода() -> None:
    """Число там, где ожидается токен домена: слово рода, а не слова домена."""
    with pytest.raises(GridParamsDataError) as caught:
        parse_grid_params({"direction": 5}, contour=Contour.SANDBOX, commission_bps=Decimal("5"))
    assert str(caught.value).startswith(GRID_VALUE_NOT_TEXT)


def test_неизвестное_имя_не_игнорируется() -> None:
    """`REQ-strategy-engine-03`: окно опечатки не открывается — имя обязано быть в реестре."""
    with pytest.raises(GridParamsDataError) as caught:
        parse_grid_params({"grid_step": 1}, contour=Contour.SANDBOX, commission_bps=Decimal("5"))
    assert str(caught.value).startswith(GRID_PARAM_UNKNOWN)


# --- разбор: названные отсутствия и особые строки --------------------------------------------


def test_комиссия_без_значения_называется_а_не_нулевая() -> None:
    """У `commission_bps` нет заводского значения: «не подано» ≠ «0» (§5.1, `ADR-139` п. 5)."""
    with pytest.raises(GridParamsDataError) as caught:
        parse_grid_params({}, contour=Contour.SANDBOX)
    assert str(caught.value).startswith(GRID_PARAM_VALUE_REQUIRED)
    declared = full_declared(omit=("commission_bps",))
    assert "commission_bps" not in declared
    params = parse_grid_params(declared, contour=Contour.SANDBOX, commission_bps=Decimal("5"))
    assert params.count("commission_bps") == 5
    assert params.sources["commission_bps"] == SOURCE_OPERATOR_CONFIG


def test_границы_паузы_по_rsi_упорядочены_значением() -> None:
    """`pause_rsi_low >= pause_rsi_high` — пустая полоса паузы: отдельное слово порядка."""
    for low, high in ((Decimal("75"), Decimal("25")), (Decimal("40"), Decimal("40"))):
        with pytest.raises(GridParamsDataError) as caught:
            parse_grid_params(
                {"pause_rsi_low": low, "pause_rsi_high": high},
                contour=Contour.SANDBOX,
                commission_bps=Decimal("5"),
            )
        assert str(caught.value).startswith(GRID_RSI_ORDER_REVERSED)


def test_порог_перестроения_производный_сверх_потолка_отказан() -> None:
    """Пол «2×`base_step_pct`» обязан читаться и для производного значения: 2×6 > 10."""
    with pytest.raises(GridParamsDataError) as caught:
        derived_free_params(base_step_pct=Decimal("6"))
    text = str(caught.value)
    assert text.startswith(GRID_PARAM_ABOVE_CEILING)
    assert "12" in text


def test_производный_порог_на_поле_принят_с_отметкой_источника() -> None:
    """2×0.2 = 0.4 внутри 0.2…10: значение законно, источник — `derived_default`."""
    params = derived_free_params(base_step_pct=Decimal("0.2"))
    assert params.amount("recenter_trigger_pct") == Decimal("0.4")
    assert params.sources["recenter_trigger_pct"] == SOURCE_DERIVED_DEFAULT


def test_объявленный_порог_не_получает_производной_проверки_и_свой_пол_держит() -> None:
    """Объявленное значение проверяется тем же полом «2×`base_step_pct`»; двойного слова нет."""
    params = grid_params(base_step_pct=Decimal("0.2"), recenter_trigger_pct=Decimal("0.5"))
    assert params.sources["recenter_trigger_pct"] == SOURCE_DECLARED
    assert params.amount("recenter_trigger_pct") == Decimal("0.5")
    with pytest.raises(GridParamsDataError) as caught:
        grid_params(base_step_pct=Decimal("0.2"), recenter_trigger_pct=Decimal("0.15"))
    assert str(caught.value).startswith(GRID_PARAM_BELOW_FLOOR)


def test_стоп_выключен_только_на_бумаге() -> None:
    """`stop_mode = off` вне бумажного контура — отказ; на бумаге — законно.

    Положительная точка бумаги заперта, а проверка контура отделена от стража
    циеремонии: бумажная подмена «контура» на «циеремонию» краснит пробу —
    отключение стопов с допуском маржи в `sandbox` обязано отказать контуром,
    а не пройти по требованию двойного TOTP (`ADR-139` п. 7).
    """
    paper = parse_grid_params(
        {"stop_mode": "off"}, contour=Contour.PAPER, commission_bps=Decimal("5")
    )
    assert paper.token("stop_mode") == "off"
    assert paper.ceremony_required is False
    with pytest.raises(GridParamsDataError) as caught:
        parse_grid_params(
            {"stop_mode": "off"}, contour=Contour.SANDBOX, commission_bps=Decimal("5")
        )
    assert str(caught.value).startswith(GRID_STOP_MODE_OFF_NOT_PAPER)
    with pytest.raises(GridParamsDataError) as caught:
        grid_params(stop_mode="off", allow_margin=True)
    assert str(caught.value).startswith(GRID_STOP_MODE_OFF_NOT_PAPER)


def test_значения_ровно_на_границах_диапазонов_приняты() -> None:
    """Границы доменов заперты положительной точкой, а не только словом отказа.

    `levels = 1`, `order_lots_min = 1`, `max_orders_per_min = 1`,
    `base_step_pct = 0.2`, `step_growth = 1.0`, `volume_mult = 1.0`,
    `take_profit_pct = 0.3`, `pause_move_pct_5m = 0.5` — все восемь стоят ровно на полу
    или потолке `§5.1`; ослабление пола слоя (`Gt -> GtE`) на этих строках краснит
    пробу: на прежнем коде граница проходит, а значение под ней отказывает.
    """
    params = grid_params(
        levels=1,
        order_lots_min=1,
        max_orders_per_min=1,
        base_step_pct=Decimal("0.2"),
        step_growth=Decimal("1.0"),
        volume_mult=Decimal("1.0"),
        take_profit_pct=Decimal("0.3"),
        pause_move_pct_5m=Decimal("0.5"),
    )
    assert params.count("levels") == 1
    assert params.amount("base_step_pct") == Decimal("0.2")
    assert params.amount("volume_mult") == Decimal("1.0")


def test_маржа_требует_циеремонию_но_допуск_не_решает() -> None:
    """Слой помечает требование двойного TOTP (§6.5/§6.6), не проводя церемонию."""
    assert grid_params(allow_margin=True).ceremony_required is True
    assert grid_params().ceremony_required is False


def test_факт_ряда_отсутствует_и_это_названо_парой() -> None:
    """`exit_order_type = market` требует `max_slippage_bps`, а строки §5.1 у него нет."""
    params = grid_params(exit_order_type="market")
    assert params.undeclared_facts == (("max_slippage_bps", GRID_FACT_ROW_UNDECLARED),)
    assert grid_params(exit_order_type="limit").undeclared_facts == ()
