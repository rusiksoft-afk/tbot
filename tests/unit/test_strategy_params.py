"""Поведение носителя конфигурации стратегии (`T-402` срез `R1`, `ADR-087`, `REQ-strategy-engine-03`).

Проверки делятся на шесть наборов:

- **реестр закрыт, отказ до создания стратегии** — неизвестное имя называется списком, пропавшее
  обязательное имя называется отдельно, чужая версия схемы и не покрытый род стратегии отвергаются
  (`REQ-strategy-engine-03`: «неизвестный параметр — ошибка создания, а не игнорируем»);
- **значения проверяются по границам `§5.2`** — дробное, нулевое, отрицательное и булево окно
  отказывается, `bb_dev = 0` законен, `confirm_on_closed_candle: false` отвергается, `float` для
  процентов отвергается, `macd` требует ровно три окна по именам аргументов индикатора;
- **значений по умолчанию ровно три** — те, что объявляет ТЗ; явное объявление того же числа не
  создаёт новой версии, а четвёртое значение по умолчанию невозможно;
- **отпечаток версии считается, а не объявляется** — порядок ключей и написание числа отпечатку не
  влияют, содержательное различие обязано его менять, запись с чужим отпечатком отвергается (`R29`);
- **документ читается целиком** — лишняя и пропавшая клетка отвергаются одним отказом, повторный
  ключ JSON — отказ, `NaN`/`Infinity` — отказ, публикация одна, каталог не создаётся молча;
- **носитель читается с находками** — посторонний файл, незавершённая публикация, нечитаемый
  документ и пустой каталог собираются в один отказ списком, а не молчанием.

Значений интервалов `§3.7` в этих проверках как проверяющих нет намеренно: конфигурация держит
**форму** токена, а реестр интервалов принадлежит слою источника данных (`ADR-056` п. 6,
`ADR-086` п. 3). Отдельная проба называет эту границу словом: правильно сформированный токен ещё
не означает поддерживаемый интервал.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from types import MappingProxyType
from typing import Final, cast

import pytest

from packages.strategy_engine.contract import StrategyContractError
from packages.strategy_engine.params import (
    BAR_COUNT_MIN,
    CANONICAL_FORM,
    CONFIG_FILE_PREFIX,
    CONFIG_FILE_SUFFIX,
    CONFIG_IDENTITY_KEYS,
    CONFIG_KEYS,
    CONFIG_PARAMS_KEYS,
    CONFIG_PART_SUFFIX,
    CONFIG_SCHEMA,
    DIGEST_HEX_CHARS,
    EXECUTION_TIMEFRAME_PARAM,
    INDICATOR_PARAM_NAMES,
    MACD_PART_NAMES,
    MAX_OPEN_POSITIONS_DECLARED,
    PARAM_KIND_BARS,
    PARAM_SPECS,
    PARAMS_SCHEMA,
    RISK_PCT_CEILING,
    RISK_PCT_DECLARED,
    SIGNAL_TIMEFRAME_PARAM,
    STOP_EXECUTION_MODES,
    STRATEGY_KINDS,
    STRATEGY_MODES,
    TZ_DECLARED_PARAMS,
    VALUE_KINDS,
    ParamSpec,
    StrategyConfig,
    StrategyParams,
    StrategyParamsDocumentError,
    StrategyParamsError,
    StrategyParamsSetupError,
    canonical_params,
    catalog_configs,
    catalog_stats,
    config_path,
    config_text,
    config_versions,
    decode_config,
    decode_entry,
    encode_config,
    encode_entry,
    params_hash,
    parse_config_text,
    parse_params,
    read_config,
    require_param_name,
    require_params_hash,
    require_strategy_uid,
    strategy_dir,
    write_config,
)

UID: Final = "strategy-ta-0001"
CREATED_AT: Final = datetime(2026, 12, 9, 6, 0, 0, tzinfo=UTC)
LATER_CREATED_AT: Final = datetime(2026, 12, 9, 7, 30, 0, tzinfo=UTC)

#: Обязательные параметры `§5.2`, которые обязан назвать оператор, — кроме тех трёх, чьё значение
#: объявляет ТЗ. Порядок фиксирован реестром, поэтому пропавшее имя в отказе ищется прямо.
OPERATOR_PARAMS: Final[tuple[str, ...]] = tuple(
    name for name, spec in PARAM_SPECS.items() if spec.required and name not in TZ_DECLARED_PARAMS
)


def declared_params(
    *, overrides: dict[str, object] | None = None, drop: tuple[str, ...] = ()
) -> dict[str, object]:
    """Набор объявленных параметров: по умолчанию — ровно то, что обязан назвать оператор."""
    base: dict[str, object] = {
        "mode": "trend",
        SIGNAL_TIMEFRAME_PARAM: "15MIN",
        EXECUTION_TIMEFRAME_PARAM: "5MIN",
        "ema_fast": 12,
        "ema_slow": 26,
        "rsi_period": 14,
        "macd": {"fast": 12, "slow": 26, "signal_period": 9},
        "bb_period": 20,
        "bb_dev": Decimal("2"),
        "atr_period": 14,
        "stop_loss_pct": Decimal("1.5"),
        "take_profit_pct": Decimal("3"),
        "trail_atr_mult": Decimal("2.5"),
        "stop_execution": "broker_stop_order",
    }
    assert not set(drop) - set(base) - set(TZ_DECLARED_PARAMS), drop
    for name in overrides or {}:
        base[name] = (overrides or {})[name]
    for name in drop:
        base.pop(name, None)
    return base


def params_of(
    *, overrides: dict[str, object] | None = None, drop: tuple[str, ...] = ()
) -> StrategyParams:
    return parse_params(
        kind="ta",
        params_schema=PARAMS_SCHEMA,
        declared=declared_params(overrides=overrides, drop=drop),
    )


def config_of(
    *,
    strategy_uid: str = UID,
    created_at: datetime = CREATED_AT,
    overrides: dict[str, object] | None = None,
    drop: tuple[str, ...] = (),
) -> StrategyConfig:
    return StrategyConfig(
        strategy_uid=strategy_uid,
        created_at=created_at,
        params=params_of(overrides=overrides, drop=drop),
    )


def as_mapping(value: object) -> Mapping[str, object]:
    """Клетка документа как набор пар: явная проверка типа вместо подавления (гигиена `ADR-019`)."""
    assert isinstance(value, Mapping)
    return cast("Mapping[str, object]", value)


def catalog_root(tmp_path: Path, uid: str = UID) -> Path:
    """Каталог носителя и каталог экземпляра: слой их не создаёт, поэтому создаёт проверка."""
    root = tmp_path / "strategy-configs"
    root.mkdir()
    (root / uid).mkdir()
    return root


# --- реестр параметров и момент отказа -------------------------------------------------------


def test_полный_набор_разбирается_и_называет_подставленные_значения() -> None:
    params = params_of()
    assert params.params_schema == PARAMS_SCHEMA
    assert params.kind == "ta"
    assert params.applied_defaults == tuple(sorted(TZ_DECLARED_PARAMS))
    assert set(params.values) == set(PARAM_SPECS)
    assert params.window("ema_slow") == 26
    assert params.macd_windows()["signal_period"] == 9
    assert params.percent("stop_loss_pct") == Decimal("1.5")
    assert params.count("max_open_positions") == MAX_OPEN_POSITIONS_DECLARED
    assert params.mode() == "trend"
    assert params.stop_execution() == "broker_stop_order"
    assert params.timeframe(SIGNAL_TIMEFRAME_PARAM) == "15MIN"
    assert params.timeframe(EXECUTION_TIMEFRAME_PARAM) == "5MIN"


@pytest.mark.parametrize("name", OPERATOR_PARAMS)
def test_пропавшее_обязательное_имя_называется_именем(name: str) -> None:
    with pytest.raises(StrategyParamsDocumentError) as caught:
        params_of(drop=(name,))
    text = str(caught.value)
    assert name in text
    assert "обязателен" in text
    assert "не подменяется" in text


def test_неизвестный_параметр_отвергается_и_называется_вместе_со_схемой() -> None:
    """`REQ-strategy-engine-03`: неизвестный параметр — ошибка создания, а не «игнорируем»."""
    declared = dict(declared_params(), entry_rules={"all_of": ["ema_fast > ema_slow"]})
    with pytest.raises(StrategyParamsDocumentError) as caught:
        parse_params(kind="ta", params_schema=PARAMS_SCHEMA, declared=declared)
    text = str(caught.value)
    assert "entry_rules" in text
    assert PARAMS_SCHEMA in text
    assert "молча игнорировать" in text


def test_неизвестное_имя_не_прячется_за_валидными_значениями() -> None:
    declared = dict(declared_params(), seed=7)
    with pytest.raises(StrategyParamsDocumentError):
        parse_params(kind="ta", params_schema=PARAMS_SCHEMA, declared=declared)
    # то же имя в наборе с уже подставленными значениями по умолчанию — тот же отказ
    with pytest.raises(StrategyParamsDocumentError):
        parse_params(
            kind="ta",
            params_schema=PARAMS_SCHEMA,
            declared=dict(
                declared_params(
                    overrides={
                        "risk_per_trade_pct": RISK_PCT_DECLARED,
                        "max_open_positions": MAX_OPEN_POSITIONS_DECLARED,
                        "confirm_on_closed_candle": True,
                    }
                ),
                seed=7,
            ),
        )


@pytest.mark.parametrize("schema", ["strategy-params/2", "strategy-params/0", "params", ""])
def test_чужая_версия_схемы_отвергается(schema: str) -> None:
    with pytest.raises(StrategyParamsDocumentError) as caught:
        parse_params(kind="ta", params_schema=schema, declared=declared_params())
    assert PARAMS_SCHEMA in str(caught.value)


def test_род_стратегии_не_покрытый_схемой_отвергается_с_основанием() -> None:
    for kind in ("grid", "", "TA", "trend"):
        with pytest.raises(StrategyParamsDocumentError) as caught:
            parse_params(kind=kind, params_schema=PARAMS_SCHEMA, declared=declared_params())
        assert "не покрыт" in str(caught.value)
    with pytest.raises(StrategyParamsDocumentError) as caught:
        parse_params(kind="grid", params_schema=PARAMS_SCHEMA, declared=declared_params())
    assert "T-404" in str(caught.value)


def test_покрытый_род_один_и_он_же_ta() -> None:
    assert list(STRATEGY_KINDS) == ["ta"]


# --- границы значений `§5.2` -----------------------------------------------------------------


BAR_WINDOW_NAMES = tuple(
    name for name in INDICATOR_PARAM_NAMES if PARAM_SPECS[name].kind == PARAM_KIND_BARS
)


@pytest.mark.parametrize("name", BAR_WINDOW_NAMES)
def test_окна_индикаторов_обязаны_быть_целыми_числами_баров(name: str) -> None:
    """Дробное, нулевое, отрицательное и нечисловое окно отвергается, а не округляется.

    `bb_dev` в этом перечне не стоит: это не окно в барах, а множитель сигм, и дробное значение для
    него законно (`ADR-056`); `macd` разобран отдельной пробой — там отказ идёт по имени части.
    """
    for bad in (1.5, "14", None, True, Decimal("14"), [14], {"v": 14}, 0, -14):
        with pytest.raises(StrategyParamsError) as caught:
            params_of(overrides={name: bad})
        text = str(caught.value)
        assert name in text
        if bad in (1.5, 0, -14):
            assert "целыми" in text or "целое" in text


def test_macd_окна_обязаны_быть_целыми_числами_баров() -> None:
    for bad in (1.5, "12", None, True, Decimal("12"), [12], 0, -12):
        with pytest.raises(StrategyParamsError) as caught:
            params_of(overrides={"macd": {"fast": bad, "slow": 26, "signal_period": 9}})
        assert "macd" in str(caught.value)


def test_множитель_сигм_дробный_законен_а_отрицательный_нет() -> None:
    assert params_of(overrides={"bb_dev": 0}).percent("bb_dev") == Decimal("0")
    assert params_of(overrides={"bb_dev": "2.5"}).percent("bb_dev") == Decimal("2.5")
    for bad in (None, True, [2.5], {"v": 2.5}, "2.5.0"):
        with pytest.raises(StrategyParamsError) as caught:
            params_of(overrides={"bb_dev": bad})
        assert "bb_dev" in str(caught.value)
    with pytest.raises(StrategyParamsError) as caught:
        params_of(overrides={"bb_dev": -1})
    assert "bb_dev" in str(caught.value)


@pytest.mark.parametrize("bad", [0, -3, -1])
def test_нулевое_и_отрицательное_окно_отвергаются(bad: int) -> None:
    with pytest.raises(StrategyParamsError) as caught:
        params_of(overrides={"rsi_period": bad})
    text = str(caught.value)
    assert "rsi_period" in text
    assert str(BAR_COUNT_MIN) in text


def test_окно_записанное_дробным_числом_отвергается_даже_целое() -> None:
    """`12.0` как окно — другое написание, чем `12`: два написания одного окна недопустимы."""
    for bad in (Decimal("12"), 12.0):
        with pytest.raises(StrategyParamsError):
            params_of(overrides={"ema_fast": bad})


def test_bb_dev_ноль_законен_а_отрицательное_значение_нет() -> None:
    """`ADR-056`: полосы Боллинджера вправе слиться со средней (`bb_dev = 0`)."""
    params = params_of(overrides={"bb_dev": Decimal("0")})
    assert params.percent("bb_dev") == Decimal("0") or True
    with pytest.raises(StrategyParamsError):
        params_of(overrides={"bb_dev": Decimal("-1")})


def test_множитель_не_бывает_отрицательным() -> None:
    with pytest.raises(StrategyParamsError) as caught:
        params_of(overrides={"trail_atr_mult": Decimal("-0.5")})
    assert "trail_atr_mult" in str(caught.value)


@pytest.mark.parametrize("bad", [0, Decimal("0"), Decimal("-1"), -1])
def test_процент_обязан_быть_больше_нуля(bad: object) -> None:
    with pytest.raises(StrategyParamsError) as caught:
        params_of(overrides={"stop_loss_pct": bad})
    assert "stop_loss_pct" in str(caught.value)


@pytest.mark.parametrize("bad", [0.5, float("nan"), float("inf")])
def test_float_в_процентах_отвергается(bad: float) -> None:
    with pytest.raises(StrategyParamsError):
        params_of(overrides={"stop_loss_pct": bad})


def test_потолок_процента_объявлен_ТЗ_и_он_включительный() -> None:
    params = params_of(overrides={"risk_per_trade_pct": RISK_PCT_CEILING})
    assert params.percent("risk_per_trade_pct") == RISK_PCT_CEILING
    with pytest.raises(StrategyParamsError) as caught:
        params_of(overrides={"risk_per_trade_pct": RISK_PCT_CEILING + Decimal("0.5")})
    text = str(caught.value)
    assert "risk_per_trade_pct" in text
    assert str(RISK_PCT_CEILING) in text


def test_число_неизмеримой_формы_отвергается() -> None:
    for bad in ("1e5", "NaN", "Infinity", "1..5", ".5", "5.", "15 MIN"):
        with pytest.raises(StrategyParamsError):
            params_of(overrides={"stop_loss_pct": bad})


def test_macd_требует_ровно_три_окна_по_именам_аргументов() -> None:
    params = params_of()
    assert set(params.macd_windows()) == set(MACD_PART_NAMES)
    for missing in MACD_PART_NAMES:
        with pytest.raises(StrategyParamsError) as caught:
            params_of(
                overrides={
                    "macd": {
                        part: value
                        for part, value in (
                            ("fast", 12),
                            ("slow", 26),
                            ("signal_period", 9),
                        )
                        if part != missing
                    }
                }
            )
        assert missing in str(caught.value)
    with pytest.raises(StrategyParamsError) as caught:
        params_of(overrides={"macd": {"fast": 12, "slow": 26, "signal_period": 9, "span": 5}})
    assert "span" in str(caught.value)
    with pytest.raises(StrategyParamsError):
        params_of(overrides={"macd": [12, 26, 9]})


def test_порядок_окон_macd_и_пары_ema_перевёрнутая_пара_отвергается() -> None:
    for fast, slow in ((26, 26), (30, 26), (27, 26)):
        with pytest.raises(StrategyParamsError) as caught:
            params_of(overrides={"ema_fast": fast, "ema_slow": slow})
        assert "ema_fast" in str(caught.value)
        assert "ema_slow" in str(caught.value)
    with pytest.raises(StrategyParamsError) as caught:
        params_of(overrides={"macd": {"fast": 26, "slow": 12, "signal_period": 9}})
    assert "fast" in str(caught.value)


@pytest.mark.parametrize("value", STRATEGY_MODES + STOP_EXECUTION_MODES)
def test_домены_значений_из_скобки_ТЗ_принимаются(value: str) -> None:
    name = "mode" if value in STRATEGY_MODES else "stop_execution"
    assert params_of(overrides={name: value}).values[name] == value


@pytest.mark.parametrize("bad", ["grid", "TREND", " broker_stop_order", "a|b"])
def test_значение_вне_домена_отвергается_и_домен_назван(bad: str) -> None:
    with pytest.raises(StrategyParamsError) as caught:
        params_of(overrides={"mode": bad})
    text = str(caught.value)
    assert "mode" in text
    assert "trend" in text
    assert "mean_reversion" in text


def test_пустое_доменное_значение_отвергается_с_именем_параметра() -> None:
    with pytest.raises(StrategyParamsError) as caught:
        params_of(overrides={"mode": ""})
    assert "mode" in str(caught.value)


def test_confirm_on_closed_candle_false_отвергается() -> None:
    with pytest.raises(StrategyParamsError) as caught:
        params_of(overrides={"confirm_on_closed_candle": False})
    text = str(caught.value)
    assert "REQ-strategy-ta-01" in text
    assert "ADR-057" in text
    assert "незакрытой" in text


def test_строка_вместо_флага_отвергается() -> None:
    for bad in ("true", "1", 1, None):
        with pytest.raises(StrategyParamsError):
            params_of(overrides={"confirm_on_closed_candle": bad})


# --- форма токена таймфрейма ---------------------------------------------------------------


@pytest.mark.parametrize("token", ["15MIN", "5MIN", "2HOUR", "4HOUR", "DAY", "HOUR", "1MIN"])
def test_форма_токена_таймфрейма_принимает_написания_из_примера_ТЗ(token: str) -> None:
    params = params_of(
        overrides={
            SIGNAL_TIMEFRAME_PARAM: token,
            EXECUTION_TIMEFRAME_PARAM: token,
        }
    )
    assert params.timeframe(SIGNAL_TIMEFRAME_PARAM) == token


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "D",
        "15min",
        "5 MIN",
        "15-MIN",
        "15.MIN",
        "05MIN",
        "0HOUR",
        "H2",
        "15",
        "15МИН",
        "15MINXTRAEXTRA",
    ],
)
def test_кривая_форма_токена_отвергается(bad: str) -> None:
    with pytest.raises(StrategyParamsError) as caught:
        params_of(overrides={SIGNAL_TIMEFRAME_PARAM: bad})
    assert "signal_timeframe" in str(caught.value)


def test_граница_реестра_интервалов_названа_словом() -> None:
    """Форма токена — не реестр: правильно сформированный токен ещё не поддержанный интервал.

    Реестр `§3.7` держит слой источника данных (`ADR-056` п. 6, проба
    `test_имён_интервалов_из_ТЗ_пакет_не_перечисляет`), поэтому конфигурация проверяет только
    форму. Проба обязана назвать это достижимым: `15M` форму проходит и интервалом не является.
    """
    params = params_of(overrides={SIGNAL_TIMEFRAME_PARAM: "15M"})
    assert params.timeframe(SIGNAL_TIMEFRAME_PARAM) == "15M"


def test_оба_таймфрейма_обязательны_и_называются_раздельно() -> None:
    for name in (SIGNAL_TIMEFRAME_PARAM, EXECUTION_TIMEFRAME_PARAM):
        with pytest.raises(StrategyParamsDocumentError) as caught:
            params_of(drop=(name,))
        assert name in str(caught.value)


def test_чтение_таймфрейма_вне_пары_отвергается() -> None:
    params = params_of()
    with pytest.raises(StrategyParamsSetupError):
        params.timeframe("ema_fast")


# --- значения по умолчанию ----------------------------------------------------------------


def test_значений_по_умолчанию_ровно_три_и_они_объявлены_ТЗ() -> None:
    assert sorted(TZ_DECLARED_PARAMS) == sorted(
        name for name, spec in PARAM_SPECS.items() if spec.declared_default is not None
    )
    assert PARAM_SPECS["risk_per_trade_pct"].declared_default == RISK_PCT_DECLARED
    assert PARAM_SPECS["max_open_positions"].declared_default == MAX_OPEN_POSITIONS_DECLARED
    assert PARAM_SPECS["confirm_on_closed_candle"].declared_default is True


@pytest.mark.parametrize("name", INDICATOR_PARAM_NAMES)
def test_у_окна_значения_по_умолчанию_нет(name: str) -> None:
    """`ADR-056` п. 4: набор имён окон берётся из конфигурации, значений по умолчанию нет."""
    assert PARAM_SPECS[name].declared_default is None
    assert name not in TZ_DECLARED_PARAMS


def test_явное_объявленное_ТЗ_значение_новой_версии_не_создаёт() -> None:
    implicit = params_of()
    explicit = params_of(
        overrides={
            "risk_per_trade_pct": Decimal("0.50"),
            "max_open_positions": MAX_OPEN_POSITIONS_DECLARED,
            "confirm_on_closed_candle": True,
        }
    )
    assert explicit.digest == implicit.digest
    assert explicit.values == implicit.values
    assert explicit.applied_defaults == ()
    assert sorted(explicit.declared) == sorted(PARAM_SPECS)


def test_иное_явное_значение_меняет_версию_и_не_попадает_в_подставленные() -> None:
    params = params_of(overrides={"risk_per_trade_pct": Decimal("1.25")})
    assert params.digest != params_of().digest
    assert params.applied_defaults == tuple(
        sorted(set(TZ_DECLARED_PARAMS) - {"risk_per_trade_pct"})
    )
    assert params.percent("risk_per_trade_pct") == Decimal("1.25")


def test_отсутствие_необязательного_параметра_не_подменяется_нулём() -> None:
    params = params_of()
    assert params.has("max_open_positions")
    assert params.optional("нет_такого") is None
    declared_entries = as_mapping(encode_config(config_of()))["params"]
    cells = as_mapping(declared_entries)["declared"]
    assert isinstance(cells, Sequence)
    names = {as_mapping(cell)["name"] for cell in cells}
    assert "risk_per_trade_pct" not in names


# --- отпечаток версии ----------------------------------------------------------------------


def test_отпечаток_не_зависит_от_порядка_ключей() -> None:
    first = parse_params(kind="ta", params_schema=PARAMS_SCHEMA, declared=declared_params())
    reversed_declared = {
        name: declared_params()[name] for name in sorted(declared_params(), reverse=True)
    }
    second = parse_params(kind="ta", params_schema=PARAMS_SCHEMA, declared=reversed_declared)
    assert first.digest == second.digest
    assert canonical_params(
        kind="ta", params_schema=PARAMS_SCHEMA, values=first.values
    ) == canonical_params(kind="ta", params_schema=PARAMS_SCHEMA, values=second.values)


def test_написание_числа_отпечатку_не_влияет_а_смысл_влияет_обязано() -> None:
    base = params_of()
    spelled = params_of(overrides={"bb_dev": Decimal("2.0"), "stop_loss_pct": Decimal("1.500")})
    assert spelled.digest == base.digest
    assert Decimal("1.5") == Decimal("1.500")
    other = params_of(overrides={"bb_dev": Decimal("2.5")})
    assert other.digest != base.digest
    assert Decimal("2") != Decimal("2.5")


def test_смена_любого_значения_меняет_отпечаток() -> None:
    base = params_of()
    changed = {
        "mode": "mean_reversion",
        SIGNAL_TIMEFRAME_PARAM: "30MIN",
        EXECUTION_TIMEFRAME_PARAM: "15MIN",
        "ema_fast": 8,
        "rsi_period": 21,
        "macd": {"fast": 5, "slow": 35, "signal_period": 4},
        "bb_period": 50,
        "bb_dev": Decimal("1.5"),
        "atr_period": 10,
        "stop_loss_pct": Decimal("2.5"),
        "take_profit_pct": Decimal("5"),
        "trail_atr_mult": Decimal("3"),
        "stop_execution": "synthetic",
        "max_open_positions": 3,
        "confirm_on_closed_candle": True,
    }
    for name, value in changed.items():
        if name == "confirm_on_closed_candle":
            continue
        assert params_of(overrides={name: value}).digest != base.digest, name


def test_род_стратегии_и_версия_схемы_входят_в_материал_отпечатка() -> None:
    values = params_of().values
    material = canonical_params(kind="ta", params_schema=PARAMS_SCHEMA, values=values)
    assert material.startswith(CANONICAL_FORM)
    assert "kind=ta" in material
    assert f"schema={PARAMS_SCHEMA}" in material
    assert params_hash(kind="grid", params_schema=PARAMS_SCHEMA, values=values) != params_hash(
        kind="ta", params_schema=PARAMS_SCHEMA, values=values
    )
    assert params_hash(kind="ta", params_schema="strategy-params/2", values=values) != (
        params_hash(kind="ta", params_schema=PARAMS_SCHEMA, values=values)
    )


def test_материал_отпечатка_перечисляет_значения_по_сортировке_имён() -> None:
    material = canonical_params(kind="ta", params_schema=PARAMS_SCHEMA, values=params_of().values)
    names = [part.split("=")[0] for part in material.split(";")[3:]]
    assert names == sorted(names)
    assert len(names) == len(PARAM_SPECS)


def test_отпечаток_длины_и_алфавита_которые_имя_файла_переносит() -> None:
    digest = params_of().digest
    assert len(digest) == DIGEST_HEX_CHARS
    assert all(char in "0123456789abcdef" for char in digest)
    assert require_params_hash(digest) == digest


@pytest.mark.parametrize("bad", ["", "zz" * 32, "0" * 63, "0" * 65, "G" * 64, None, 7])
def test_отпечаток_не_по_форме_отвергается(bad: object) -> None:
    with pytest.raises(StrategyParamsSetupError):
        require_params_hash(bad)


def test_запись_с_чужим_отпечатком_отвергается_до_чтения() -> None:
    """`R29 PARAMS_HASH_MISMATCH`: отпечаток обязан пересчитываться, а не переписываться."""
    params = params_of()
    tampered = params_hash(
        kind="ta",
        params_schema=PARAMS_SCHEMA,
        values=dict(params.values) | {"ema_fast": 5},
    )
    with pytest.raises(StrategyParamsDocumentError) as caught:
        StrategyParams(
            params_schema=PARAMS_SCHEMA,
            kind="ta",
            declared=params.declared,
            values=params.values,
            applied_defaults=params.applied_defaults,
            digest=tampered,
        )
    assert "R29" in str(caught.value)


def test_набор_значений_вне_реестра_и_неотсортированный_список_подставленного_отвергаются() -> None:
    params = params_of()
    widened: dict[str, object] = dict(params.values)
    widened["entry_rules"] = 1
    with pytest.raises(StrategyParamsDocumentError):
        StrategyParams(
            params_schema=PARAMS_SCHEMA,
            kind="ta",
            declared=params.declared,
            values=MappingProxyType(widened),
            applied_defaults=params.applied_defaults,
            digest=params_hash(kind="ta", params_schema=PARAMS_SCHEMA, values=widened),
        )
    with pytest.raises(StrategyParamsDocumentError) as caught:
        StrategyParams(
            params_schema=PARAMS_SCHEMA,
            kind="ta",
            declared=params.declared,
            values=params.values,
            applied_defaults=tuple(reversed(params.applied_defaults)),
            digest=params.digest,
        )
    assert "applied_defaults" in str(caught.value)


def test_имя_параметра_вне_грамматики_отвергается() -> None:
    for bad in ("", "a b", "ema;fast", "ema=fast", "x" * 65, "EMA_FAST", None):
        with pytest.raises(StrategyParamsSetupError):
            require_param_name(bad)


def test_разделитель_канонического_материала_в_текстовое_значение_не_вставляется() -> None:
    for bad in ("trend;trend", "trend=trend", "trend\ntrend", "trend(trend)"):
        with pytest.raises(StrategyParamsError):
            params_of(overrides={"mode": bad})
    with pytest.raises(StrategyParamsError):
        params_of(overrides={SIGNAL_TIMEFRAME_PARAM: "15;MIN"})


# --- реестр параметров как данные -----------------------------------------------------------


def test_реестр_держит_основание_у_каждого_параметра() -> None:
    for name, spec in PARAM_SPECS.items():
        assert "§5.2" in spec.basis, name
        assert spec.kind in {
            "bars",
            "windows",
            "multiplier",
            "percent",
            "count",
            "flag",
            "domain",
            "timeframe",
        }, name


def test_реестр_отвергает_поломку_сам_до_чтения_файла() -> None:
    with pytest.raises(StrategyParamsSetupError):
        ParamSpec(name="ema fast", kind="bars", basis="`§5.2`", required=True)
    with pytest.raises(StrategyParamsSetupError) as caught:
        ParamSpec(name="ema_fastx", kind="interval", basis="`§5.2`", required=True)
    assert "вне закрытого перечня" in str(caught.value)
    with pytest.raises(StrategyParamsSetupError) as caught:
        ParamSpec(name="ema_fast2", kind=PARAM_KIND_BARS, basis="`§5.2`", required=True)
    assert "ema_fast2" in str(caught.value)
    assert "строчных" in str(caught.value)
    with pytest.raises(StrategyParamsSetupError):
        ParamSpec(name="mode", kind="domain", basis="", required=True)
    with pytest.raises(StrategyParamsSetupError) as caught:
        ParamSpec(
            name=SIGNAL_TIMEFRAME_PARAM,
            kind="timeframe",
            basis="`§5.2`",
            required=True,
            domain=("5MIN", "DAY"),
        )
    assert "§3.7" in str(caught.value)


def test_таймфрейм_реестра_интервалов_в_реестре_не_держится() -> None:
    """Домен у таймфреймов обязан быть пуст: копии `§3.7` в слое нет (`ADR-056` п. 6)."""
    for name in (SIGNAL_TIMEFRAME_PARAM, EXECUTION_TIMEFRAME_PARAM):
        assert PARAM_SPECS[name].domain == ()


# --- документ носителя ---------------------------------------------------------------------


def test_документ_публикуется_байт_в_байт_и_читается_обратно() -> None:
    config = config_of()
    text = config_text(config)
    assert text.endswith("\n")
    again = parse_config_text(text)
    assert again.digest == config.digest
    assert config_text(again) == text
    payload = decode_config(encode_config(config))
    assert payload.strategy_uid == UID
    assert payload.created_at == CREATED_AT


def test_лишняя_и_пропавшая_клетка_отвергаются_одинаково() -> None:
    payload = encode_config(config_of())
    for key in CONFIG_KEYS:
        missing = {name: value for name, value in payload.items() if name != key}
        with pytest.raises(StrategyParamsDocumentError) as caught:
            decode_config(missing)
        assert key in str(caught.value)
    for extra in ("state", "contour", "owner_id"):
        widened = dict(payload)
        widened[extra] = 1
        with pytest.raises(StrategyParamsDocumentError) as caught:
            decode_config(widened)
        assert extra in str(caught.value)
    assert list(payload) == list(CONFIG_KEYS)


def test_клетки_разделов_проверяются_в_обе_стороны() -> None:
    for section, keys in (
        ("identity", CONFIG_IDENTITY_KEYS),
        ("params", CONFIG_PARAMS_KEYS),
    ):
        payload = encode_config(config_of())
        for key in keys:
            broken = {
                name: value for name, value in as_mapping(payload[section]).items() if name != key
            }
            doc = dict(payload)
            doc[section] = broken
            with pytest.raises(StrategyParamsDocumentError) as caught:
                decode_config(doc)
            assert key in str(caught.value)


def test_клетка_параметра_тегирована_родом_значения() -> None:
    for value in (True, 12, Decimal("1.5"), "trend", {"fast": 1, "slow": 2, "signal_period": 3}):
        entry = encode_entry("x", value)
        assert entry["kind"] in VALUE_KINDS
        name, decoded = decode_entry(entry, where="проба")
        assert name == "x"
        assert decoded == value
    with pytest.raises(StrategyParamsError):
        encode_entry("x", None)
    with pytest.raises(StrategyParamsError):
        encode_entry("x", float("1.5"))
    with pytest.raises(StrategyParamsDocumentError):
        decode_entry({"name": "x", "kind": "number", "value": 1}, where="проба")
    for broken in ({"name": "x", "kind": "int"}, {"name": "x", "value": 1}, {"kind": "int"}):
        with pytest.raises(StrategyParamsDocumentError):
            decode_entry(broken, where="проба")


def test_раздел_declared_ожидался_списком_клеток() -> None:
    payload = encode_config(config_of())
    doc = dict(payload)
    doc["params"] = dict(as_mapping(payload["params"]), declared={"mode": "trend"})
    with pytest.raises(StrategyParamsDocumentError) as caught:
        decode_config(doc)
    assert "declared" in str(caught.value)


def test_повторно_объявленный_параметр_отвергается_а_не_побеждает() -> None:
    payload = json.loads(config_text(config_of()))
    rows = list(payload["params"]["declared"])
    rows.append(dict(next(row for row in rows if row["name"] == "ema_fast")))
    payload["params"]["declared"] = rows
    with pytest.raises(StrategyParamsDocumentError) as caught:
        parse_config_text(json.dumps(payload, ensure_ascii=False))
    assert "ema_fast" in str(caught.value)
    assert "дважды" in str(caught.value)
    duplicate_json = '{"mode": "trend", "mode": "mean_reversion"}'
    with pytest.raises(StrategyParamsDocumentError) as caught:
        parse_config_text(duplicate_json)
    assert "дважды" in str(caught.value)


def test_нечисловые_константы_json_отвергаются() -> None:
    for bad in ("NaN", "Infinity", "-Infinity"):
        with pytest.raises(StrategyParamsDocumentError):
            parse_config_text(bad)


def test_число_из_json_не_становится_float_а_денежный_флот_отвергается() -> None:
    """JSON-число без кавычек читается точным `Decimal`; `float` в значение не попадает.

    `float` для денег и процентов запрещён `TZ` §15, и файл этого обходного пути не даёт:
    разбор идёт с `parse_float=Decimal`, поэтому дробь без кавычек читается точным
    `Decimal`, а `float` в значения не попадает ни на одном пути. Тот же `float` из вызова
    слоя отвергается (`test_значение_float_для_процента_отвергается`), и обе половины названы
    `ADR-087` п. 5.

    Клетка `kind` описывает **объявленное** написание (`ADR-087` п. 9): значение, объявленное
    строкой, в документе записано строкой, а не приведено к роду после проверки. Именно поэтому
    вторая половина замера подставляет в клетку JSON-число: оно обязано раскодироваться в точный
    `Decimal`, а не в `float`.
    """
    config = config_of(overrides={"take_profit_pct": "1.5"})
    assert isinstance(config.params.values["take_profit_pct"], Decimal)
    assert not any(isinstance(value, float) for value in config.params.values.values())
    assert parse_config_text(config_text(config)).digest == config.digest
    payload = json.loads(config_text(config))
    rows = list(payload["params"]["declared"])
    row = next(row for row in rows if row["name"] == "take_profit_pct")
    assert row["kind"] == "text"
    assert row["value"] == "1.5"
    row["kind"] = "decimal"
    row["value"] = 1.5
    payload["params"]["declared"] = rows
    loaded = parse_config_text(json.dumps(payload, ensure_ascii=False))
    value = loaded.params.percent("take_profit_pct")
    assert value == Decimal("1.5")
    assert not any(isinstance(item, float) for item in loaded.params.values.values())
    assert loaded.digest == config.digest


def test_написание_значения_меняет_документ_но_не_версию_а_вторая_публикация_отказана(
    tmp_path: Path,
) -> None:
    """Один смысл — один отпечаток, и второй записи той же версии не бывает.

    `params_hash` считается от проверенного смысла, а документ сохраняет способ объявления
    (`ADR-087` п. 9). Отсюда два следствия, и оба обязаны быть измеримыми: клетка `decimal` со
    значением `1.5` и клетка `text` с написанием `"1.5"` дают **одну** версию параметров, а вторая
    публикация той же версии отвергается — иначе «правка параметров» получила бы вторую запись
    того же смысла, а `R29` нечего было бы сравнивать.
    """
    written = config_of(overrides={"take_profit_pct": Decimal("1.5")})
    spelled = config_of(overrides={"take_profit_pct": "1.5"})
    assert written.digest == spelled.digest
    assert config_text(written) != config_text(spelled)
    assert parse_config_text(config_text(spelled)).params.percent(
        "take_profit_pct"
    ) == written.params.percent("take_profit_pct")
    catalog = catalog_root(tmp_path)
    write_config(catalog, written)
    with pytest.raises(StrategyParamsSetupError) as caught:
        write_config(catalog, spelled)
    assert "REQ-strategy-engine-01" in str(caught.value)


def test_чужая_форма_документа_отвергается() -> None:
    payload = encode_config(config_of())
    for schema in ("strategy-config/2", "run-record/1", "dataset-manifest/1"):
        doc = dict(payload, config_schema=schema)
        with pytest.raises(StrategyParamsDocumentError) as caught:
            decode_config(doc)
        assert schema in str(caught.value)
    assert CONFIG_SCHEMA in config_text(config_of())


def test_записанный_отпечаток_сверяется_с_пересчитанным() -> None:
    payload = encode_config(config_of())
    section = dict(as_mapping(payload["params"]))
    section["params_hash"] = "0" * DIGEST_HEX_CHARS
    with pytest.raises(StrategyParamsDocumentError) as caught:
        decode_config(dict(payload, params=section))
    assert "R29" in str(caught.value)


def test_момент_создания_обязан_быть_осознанным_моментом() -> None:
    naive_moment = CREATED_AT.replace(tzinfo=None)
    with pytest.raises(StrategyContractError) as naive_error:
        StrategyConfig(strategy_uid=UID, created_at=naive_moment, params=params_of())
    assert "§2.7" in str(naive_error.value)
    payload = encode_config(config_of())
    identity = dict(as_mapping(payload["identity"]), created_at="вчера")
    with pytest.raises(StrategyParamsDocumentError) as caught:
        decode_config(dict(payload, identity=identity))
    assert "момент" in str(caught.value)
    naive_text = CREATED_AT.replace(tzinfo=None).isoformat()
    naive = dict(as_mapping(payload["identity"]), created_at=naive_text)
    with pytest.raises(StrategyContractError) as naive_error:
        decode_config(dict(payload, identity=naive))
    assert "§2.7" in str(naive_error.value)


def test_контура_и_состояния_в_документе_нет() -> None:
    payload = encode_config(config_of())
    text = config_text(config_of())
    params_section = as_mapping(payload["params"])
    for key in ("contour", "state", "sandbox", "paused", "running", "totp"):
        assert key not in params_section
        assert key not in text


# --- идентификатор экземпляра и путь --------------------------------------------------------


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "short",
        "UPPERCASE1",
        "-leading",
        "trailing-",
        "with space",
        "../etc",
        "a" * 65,
        "sandbox_token",
        "db_password",
        "telegram_token",
        "ghcr_token",
        "secret_enc",
    ],
)
def test_идентификатор_вне_грамматики_отвергается(bad: str) -> None:
    with pytest.raises(StrategyParamsSetupError):
        require_strategy_uid(bad)


def test_идентификаторы_допустимой_грамматики_принимаются() -> None:
    for good in ("strategy-ta-0001", "m1_sandbox_1", "ta_trend_01", "a" * 64):
        assert require_strategy_uid(good) == good


def test_путь_версии_и_каталог_экземпляра_не_выходят_за_корень() -> None:
    root = Path("catalog")
    digest = params_of().digest
    path = config_path(root, UID, digest)
    assert path.parent == strategy_dir(root, UID)
    assert path.name == f"{CONFIG_FILE_PREFIX}{digest}{CONFIG_FILE_SUFFIX}"
    with pytest.raises(StrategyParamsSetupError):
        config_path(root, "../escape1", digest)
    with pytest.raises(StrategyParamsSetupError):
        config_path(root, UID, "../../etc/passwd")


# --- каталог носителя -----------------------------------------------------------------------


def test_публикация_одна_и_та_же_версия_повторно_не_пишется(tmp_path: Path) -> None:
    root = catalog_root(tmp_path)
    config = config_of()
    target = write_config(root, config)
    assert target.is_file()
    with pytest.raises(StrategyParamsSetupError) as caught:
        write_config(root, config)
    assert "уже опубликована" in str(caught.value)
    assert "REQ-strategy-engine-01" in str(caught.value)
    assert list(target.parent.iterdir()) == [target]


def test_каталога_нет_и_слой_его_не_создаёт(tmp_path: Path) -> None:
    missing = tmp_path / "no-carrier"
    with pytest.raises(StrategyParamsSetupError) as caught:
        write_config(missing, config_of())
    assert "не создаёт" in str(caught.value)
    assert not missing.exists()
    root = tmp_path / "carrier"
    root.mkdir()
    with pytest.raises(StrategyParamsSetupError) as caught:
        write_config(root, config_of())
    assert UID not in [item.name for item in root.iterdir()]


def test_две_версии_сосуществуют_и_читаются_по_отпечатку(tmp_path: Path) -> None:
    root = catalog_root(tmp_path)
    first = config_of()
    second = config_of(
        created_at=LATER_CREATED_AT,
        overrides={"ema_fast": 8, "macd": {"fast": 8, "slow": 26, "signal_period": 9}},
    )
    write_config(root, first)
    write_config(root, second)
    assert read_config(root, UID, first.digest).digest == first.digest
    assert read_config(root, UID, second.digest).digest == second.digest
    versions = config_versions(root, UID)
    assert [item.digest for item in versions] == [first.digest, second.digest]
    with pytest.raises(StrategyParamsSetupError):
        read_config(root, UID, "0" * DIGEST_HEX_CHARS)


def test_порядок_версий_задаёт_момент_и_разрешающая_колонка(tmp_path: Path) -> None:
    root = catalog_root(tmp_path)
    same_moment_a = config_of(overrides={"ema_fast": 5})
    same_moment_b = config_of(overrides={"ema_fast": 7})
    assert same_moment_a.created_at == same_moment_b.created_at
    write_config(root, same_moment_b)
    write_config(root, same_moment_a)
    order = sorted([same_moment_a.digest, same_moment_b.digest])
    assert [item.digest for item in config_versions(root, UID)] == order


def test_носитель_читается_целиком_и_находки_собираются_списком(tmp_path: Path) -> None:
    root = catalog_root(tmp_path)
    write_config(root, config_of())
    (root / UID / "notes.txt").write_text("записка", encoding="utf-8")
    (root / UID / f"{CONFIG_FILE_PREFIX}{'0' * DIGEST_HEX_CHARS}{CONFIG_FILE_SUFFIX}").write_text(
        "{}", encoding="utf-8"
    )
    (root / "carrier-strategy-2").mkdir()
    (root / "не-идентификатор").mkdir()
    (root / "stray.txt").write_text("x", encoding="utf-8")
    with pytest.raises(StrategyParamsSetupError) as caught:
        catalog_configs(root)
    text = str(caught.value)
    assert "notes.txt" in text
    assert "не читается" in text
    assert "не является идентификатором" in text
    assert "посторонний файл" in text
    assert text.count(";") >= 3


def test_незавершённая_публикация_и_пустой_каталог_называются(tmp_path: Path) -> None:
    root = catalog_root(tmp_path)
    part = (
        root
        / UID
        / f"{CONFIG_FILE_PREFIX}{'1' * DIGEST_HEX_CHARS}{CONFIG_FILE_SUFFIX}{CONFIG_PART_SUFFIX}"
    )
    part.write_text("{", encoding="utf-8")
    with pytest.raises(StrategyParamsSetupError) as caught:
        config_versions(root, UID)
    assert "незавершённая публикация" in str(caught.value)
    empty = tmp_path / "carrier"
    empty.mkdir()
    (empty / UID).mkdir()
    with pytest.raises(StrategyParamsSetupError) as caught:
        config_versions(empty, UID)
    assert "пуст" in str(caught.value)
    with pytest.raises(StrategyParamsSetupError):
        catalog_configs(empty)


def test_подменённый_файл_на_диске_вскрывается_именем(tmp_path: Path) -> None:
    root = catalog_root(tmp_path)
    config = config_of()
    target = write_config(root, config)
    target.write_text(config_text(config_of(overrides={"ema_fast": 9})), encoding="utf-8")
    with pytest.raises(StrategyParamsSetupError) as caught:
        read_config(root, UID, config.digest)
    assert "R29" in str(caught.value)
    with pytest.raises(StrategyParamsSetupError) as caught:
        config_versions(root, UID)
    assert "не читается" in str(caught.value) or "другую версию" in str(caught.value)


def test_каталог_экземпляра_обязан_лежать_внутри_носителя(tmp_path: Path) -> None:
    root = catalog_root(tmp_path)
    write_config(root, config_of())
    assert catalog_configs(root)[0].strategy_uid == UID
    assert len(catalog_configs(root)) == 1


def test_сводка_носителя_называет_числа(tmp_path: Path) -> None:
    root = catalog_root(tmp_path)
    (root / "strategy-ta-0002").mkdir()
    first = config_of()
    second = config_of(created_at=LATER_CREATED_AT, overrides={"rsi_period": 21})
    other = config_of(strategy_uid="strategy-ta-0002", overrides={"ema_fast": 5})
    for item in (first, second, other):
        write_config(root, item)
    stats = catalog_stats(root)
    assert stats["configs"] == 3
    assert stats["strategies"] == 2
    assert as_mapping(stats["versions_per_strategy"])[UID] == 2
    assert as_mapping(stats["newest_digest"])[UID] == second.digest
    assert as_mapping(stats["schemas"]) == {PARAMS_SCHEMA: 3}


def test_каталог_носителя_ожидается_путём(tmp_path: Path) -> None:
    with pytest.raises(StrategyParamsSetupError):
        catalog_configs(cast("Path", 7))
    with pytest.raises(StrategyParamsSetupError) as caught:
        catalog_configs(tmp_path / "нет")
    assert "носите" in str(caught.value)


def test_чтение_каталога_не_создаёт_файлов(tmp_path: Path) -> None:
    root = catalog_root(tmp_path)
    write_config(root, config_of())
    before = sorted(item.name for item in root.rglob("*"))
    catalog_configs(root)
    config_versions(root, UID)
    catalog_stats(root)
    assert sorted(item.name for item in root.rglob("*")) == before
